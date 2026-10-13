// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// The production provider must establish original bucket custody/protection,
// initial-bootstrap authority, current permissions, complete spending coverage
// for the exact estimate, and cleanup readiness. This gate is required before
// EACH create. Matching proposed contents alone never grant that authority.
type deploymentPolicySeedGate interface {
	RevalidatePolicySeeds(context.Context, DeploymentApproval, OwnershipEvidence, int64) ([]byte, time.Time, error)
}

type deploymentPolicySeedStore interface {
	// Ordered as manifest-approved then cost-ceiling; nil means absent.
	// One provider observation must verify the pair and its original generations.
	ReadPolicySeeds(context.Context) ([2]*StoredObject, error)
	Create(context.Context, ControlObjectName, []byte) (ObjectDescriptor, error)
}

// DeploymentPolicySeedOptions connects initial policy execution to the same
// live ownership binding and concrete store. These ports grant no authority by
// themselves; the gate and store must establish current admission independently.
type DeploymentPolicySeedOptions struct {
	Owner              *DeploymentOwnership
	Approval           DeploymentApproval
	EstimatedRunMicros int64
	Store              deploymentPolicySeedStore
	Gate               deploymentPolicySeedGate
	Directory          StateDirectory
	Clock              func() time.Time
}

// CreateDeploymentPolicySeeds creates only the two absent, reviewed initial
// records. Existing or uncertain state remains blocked for investigation.
func CreateDeploymentPolicySeeds(ctx context.Context, o DeploymentPolicySeedOptions) ([]SeedOutcome, error) {
	step, err := newDeploymentPolicySeedStep(o.Owner, o.Approval, o.EstimatedRunMicros, o.Store, o.Gate, o.Directory, o.Clock)
	if err != nil {
		return nil, err
	}
	return step.Execute(ctx)
}

// Concrete production factories supply the original live store and admission.
// Only initial, absent policy records are supported. Existing records, even
// identical ones, require investigation; this is not WF-ENV-02 or resume.
type deploymentPolicySeedStep struct {
	mu        sync.Mutex
	owner     *DeploymentOwnership
	approval  DeploymentApproval
	estimate  int64
	store     deploymentPolicySeedStore
	gate      deploymentPolicySeedGate
	directory StateDirectory
	identity  os.FileInfo
	records   map[string]deploymentAdmissionFile
	clock     func() time.Time
	consumed  bool
	last      time.Time
}

// DeploymentPolicySeedObjects renders the two initial policy records from
// exact deployment consent. It performs no I/O and establishes no spending,
// ownership or mutation authority; the execution gate must prove those.
func DeploymentPolicySeedObjects(a DeploymentApproval, estimate int64, at time.Time) ([]SeedObject, error) {
	if !a.ValidAt(at) || estimate < 0 {
		return nil, ErrSeedIncompatible
	}
	plan, err := a.ReviewedPlan()
	if err != nil {
		return nil, ErrSeedIncompatible
	}
	review, err := plan.Review(at)
	if err != nil || (review.EnforceCostCeiling && estimate > review.MonthlyCostCeilingMicros) {
		return nil, ErrSeedIncompatible
	}
	policyName, err := ApprovedPolicyObjectName(a.Scope().Environment)
	if err != nil {
		return nil, err
	}
	ceilingName, err := CostCeilingObjectName(a.Scope().Environment)
	if err != nil {
		return nil, err
	}
	policy, err := json.Marshal(ApprovedPolicyV1{Schema: ApprovedPolicySchemaV1, SHA256: review.PolicySHA256, ApprovedBy: a.record.Account, PlanID: a.record.PlanID})
	if err != nil {
		return nil, err
	}
	ceiling, err := json.Marshal(CostCeilingV1{Schema: CostCeilingSchemaV1, Environment: a.Scope().Environment, CeilingMicros: review.MonthlyCostCeilingMicros, EstimatedRunMicros: estimate, Currency: "USD", ApprovedBy: a.record.Account, PlanID: a.record.PlanID})
	if err != nil || CheckDeploymentPolicyRecords(a, policy, ceiling, at) != nil {
		return nil, ErrSeedIncompatible
	}
	return []SeedObject{{Name: policyName, Content: policy}, {Name: ceilingName, Content: ceiling}}, nil
}

func newDeploymentPolicySeedStep(owner *DeploymentOwnership, a DeploymentApproval, estimate int64, store deploymentPolicySeedStore, gate deploymentPolicySeedGate, directory StateDirectory, clock func() time.Time) (*deploymentPolicySeedStep, error) {
	if owner == nil || store == nil || gate == nil || clock == nil {
		return nil, ErrSeedIncompatible
	}
	at := clock().UTC()
	if _, err := DeploymentPolicySeedObjects(a, estimate, at); err != nil {
		return nil, err
	}
	owner.mu.Lock()
	matches := !owner.lost && owner.scope == a.Scope()
	owner.mu.Unlock()
	if !matches {
		return nil, ErrSeedIncompatible
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return nil, err
	}
	identity, err := os.Lstat(directory.path)
	if err != nil {
		return nil, err
	}
	return &deploymentPolicySeedStep{owner: owner, approval: a, estimate: estimate, store: store, gate: gate, directory: directory, identity: identity, records: map[string]deploymentAdmissionFile{}, clock: clock, last: at}, nil
}

func (s *deploymentPolicySeedStep) path(kind string) string {
	return filepath.Join(s.directory.path, "deployment-policy-seed-"+s.approval.Scope().OperationID+"."+kind+".json")
}
func (s *deploymentPolicySeedStep) unchanged() bool {
	if _, err := NewStateDirectory(s.directory.path); err != nil {
		return false
	}
	info, err := os.Lstat(s.directory.path)
	if err != nil || !os.SameFile(info, s.identity) {
		return false
	}
	for path, record := range s.records {
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, record.identity) {
			return false
		}
		raw, err := readPrivateFile(path, MaxEnvelopeBytes)
		if err != nil || !bytes.Equal(raw, record.data) {
			return false
		}
	}
	return true
}
func (s *deploymentPolicySeedStep) write(kind string, value any) error {
	if !s.unchanged() {
		return ErrInvalidStateFile
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return ErrInvalidStateFile
	}
	path := s.path(kind)
	if err := writePrivateFileExclusive(path, raw); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	s.records[path] = deploymentAdmissionFile{bytes.Clone(raw), info}
	if !s.unchanged() {
		return ErrInvalidStateFile
	}
	return nil
}
func (s *deploymentPolicySeedStep) vacant(kinds ...string) bool {
	for _, kind := range kinds {
		if _, err := os.Lstat(s.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (s *deploymentPolicySeedStep) fresh(ctx context.Context, until time.Time) bool {
	at := s.clock().UTC()
	ok := ctx.Err() == nil && !at.Before(s.last) && at.Before(until) && s.approval.ValidAt(at) && s.unchanged()
	s.last = at
	return ok
}

// These are attempted writes, not verified creation or cleanup authority.
// Keep descriptors in memory even if the local result journal cannot be written.
type deploymentPolicySeedAttempt struct {
	Name               string
	Descriptor         ObjectDescriptor
	TransportSucceeded bool
}
type deploymentPolicySeedFailure struct {
	cause    error
	attempts []deploymentPolicySeedAttempt
}

func (e *deploymentPolicySeedFailure) Error() string { return e.cause.Error() }
func (e *deploymentPolicySeedFailure) Unwrap() error { return e.cause }
func (e *deploymentPolicySeedFailure) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, e.Error())
}
func (e *deploymentPolicySeedFailure) Attempts() []deploymentPolicySeedAttempt {
	return append([]deploymentPolicySeedAttempt(nil), e.attempts...)
}

// Failure preserves every dispatched create and its evidence. No overwrite,
// adoption, retry, compensation, or ownership release occurs here.
func (s *deploymentPolicySeedStep) Execute(ctx context.Context) ([]SeedOutcome, error) {
	if s == nil {
		return nil, ErrSeedIncompatible
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var attempts []deploymentPolicySeedAttempt
	stage := "initial admission"
	fail := func(cause error) ([]SeedOutcome, error) {
		if errors.Is(cause, context.DeadlineExceeded) {
			stage += ": observation deadline exceeded"
		} else if errors.Is(cause, context.Canceled) {
			stage += ": observation canceled"
		}
		safe := preserveDeploymentResponse(fmt.Errorf("%w: %s; preserve records and investigate", ErrSeedIncompatible, stage), cause)
		if len(attempts) == 0 {
			return nil, safe
		}
		return nil, &deploymentPolicySeedFailure{cause: safe, attempts: append([]deploymentPolicySeedAttempt(nil), attempts...)}
	}
	if s.consumed {
		return fail(nil)
	}
	s.consumed = true
	if ctx == nil || !s.fresh(ctx, s.approval.ValidUntil()) {
		return fail(nil)
	}
	// Check all possible journal collisions before dispatching either create.
	if !s.vacant("intent", "0.intent", "0.result", "0.verified", "1.intent", "1.result", "1.verified", "verified") {
		return fail(nil)
	}
	seeds, err := DeploymentPolicySeedObjects(s.approval, s.estimate, s.last)
	if err != nil {
		return fail(err)
	}
	until := s.approval.ValidUntil()
	// Refuse all preexisting policy state before the first write.
	stage = "initial policy absence"
	_, err = s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
		state, err := s.store.ReadPolicySeeds(callCtx)
		if err != nil || state[0] != nil || state[1] != nil {
			return ErrSeedIncompatible
		}
		return nil
	})
	if err != nil || !s.fresh(ctx, until) {
		return fail(err)
	}
	if s.write("intent", struct {
		Schema             string
		Approval           json.RawMessage
		EstimatedRunMicros int64
	}{"DeploymentPolicySeedsIntentV1", s.approval.JSON(), s.estimate}) != nil {
		return fail(nil)
	}
	outcomes := make([]SeedOutcome, 0, len(seeds))
	for i, seed := range seeds {
		// Each write obtains a separate current admission. A completed earlier
		// write retains its recorded deadline; it must not cap fresh evidence
		// for the next write. Original operator consent still bounds both.
		until = s.approval.ValidUntil()
		stage = "policy cost admission"
		ownership, err := s.owner.Observe(ctx)
		if err != nil {
			return fail(err)
		}
		var receipt []byte
		var admittedUntil time.Time
		initial := ownership
		ownership, err = s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
			var gateErr error
			receipt, admittedUntil, gateErr = s.gate.RevalidatePolicySeeds(callCtx, s.approval, initial, s.estimate)
			receipt = bytes.Clone(receipt)
			return gateErr
		})
		if admittedUntil.Before(until) {
			until = admittedUntil
		}
		if err != nil || !validUTC(admittedUntil) || !validUTC(until) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) || !s.fresh(ctx, until) || !ownership.FreshAt(s.last) {
			return fail(err)
		}
		stage = "policy predecessor verification"
		// Preserve the first original generation while preparing the second write.
		ownership, err = s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
			state, err := s.store.ReadPolicySeeds(callCtx)
			if err != nil {
				return ErrSeedIncompatible
			}
			for n, object := range state {
				if n >= len(outcomes) {
					if object != nil {
						return ErrSeedIncompatible
					}
				} else if object == nil || object.Descriptor != outcomes[n].Descriptor || !bytes.Equal(object.Content, seeds[n].Content) {
					return ErrSeedIncompatible
				}
			}
			return nil
		})
		if err != nil || !s.fresh(ctx, until) || !ownership.FreshAt(s.last) {
			return fail(err)
		}
		prefix := strconv.Itoa(i)
		if !s.vacant(prefix+".intent", prefix+".result", prefix+".verified", "verified") {
			return fail(nil)
		}
		if s.write(prefix+".intent", struct {
			Schema, Name       string
			Content, Admission []byte
			Ownership          json.RawMessage
			ValidUntil         time.Time
		}{"DeploymentPolicySeedCreateV1", seed.Name.String(), seed.Content, receipt, ownership.JSON(), until}) != nil || !s.fresh(ctx, until) || !ownership.FreshAt(s.last) || !s.vacant(prefix+".result", prefix+".verified", "verified") {
			return fail(nil)
		}
		dispatchUntil := until
		if ownership.ValidUntil().Before(dispatchUntil) {
			dispatchUntil = ownership.ValidUntil()
		}
		sent := s.last
		callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(sent))
		stage = "conditional policy create"
		descriptor, createErr := s.store.Create(callCtx, seed.Name, bytes.Clone(seed.Content))
		canceled := callCtx.Err() != nil
		cancel()
		received := s.clock().UTC()
		attempts = append(attempts, deploymentPolicySeedAttempt{seed.Name.String(), descriptor, createErr == nil})
		var original []byte
		var response interface{ OriginalResponse() []byte }
		if errors.As(createErr, &response) {
			original = bytes.Clone(response.OriginalResponse())
		}
		if len(original) > 128<<10 {
			return fail(createErr)
		}
		journalErr := s.write(prefix+".result", struct {
			Schema             string
			Descriptor         ObjectDescriptor
			OriginalResponse   []byte
			TransportSucceeded bool
			ReceivedAt         time.Time
		}{"DeploymentPolicySeedResultV1", descriptor, original, createErr == nil, received})
		if journalErr != nil || createErr != nil || canceled || received.Before(sent) || !s.fresh(ctx, dispatchUntil) || s.last.Before(received) || !descriptor.MatchesContent(seed.Content) || descriptor.TimeCreated.Before(sent) || descriptor.TimeCreated.After(received) {
			return fail(createErr)
		}
		stage = "created policy verification"
		// The readback creates nothing, so it is bounded by consent and
		// continuous ownership, not by the write's cost admission.
		until = s.approval.ValidUntil()
		current, err := s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
			state, err := s.store.ReadPolicySeeds(callCtx)
			if err != nil || state[i] == nil || state[i].Descriptor != descriptor || !bytes.Equal(state[i].Content, seed.Content) {
				return ErrSeedIncompatible
			}
			return nil
		})
		if err != nil || !s.fresh(ctx, until) || !current.FreshAt(s.last) {
			return fail(err)
		}
		if s.write(prefix+".verified", struct {
			Schema     string
			Descriptor ObjectDescriptor
			Ownership  json.RawMessage
		}{"DeploymentPolicySeedVerifiedV1", descriptor, current.JSON()}) != nil {
			return fail(nil)
		}
		outcomes = append(outcomes, SeedOutcome{Name: seed.Name, Descriptor: descriptor})
	}
	stage = "final policy pair verification"
	// Recheck BOTH original generations after all writes; a pair is never reported
	// complete based on two independent successful insertion responses alone.
	// Like each readback it is bounded by consent and continuous ownership.
	until = s.approval.ValidUntil()
	current, err := s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
		state, err := s.store.ReadPolicySeeds(callCtx)
		if err != nil {
			return ErrSeedIncompatible
		}
		for i, seed := range seeds {
			object := state[i]
			if object == nil || object.Descriptor != outcomes[i].Descriptor || !bytes.Equal(object.Content, seed.Content) {
				return ErrSeedIncompatible
			}
		}
		return nil
	})
	if err != nil || !s.fresh(ctx, until) || !current.FreshAt(s.last) {
		return fail(err)
	}
	type savedOutcome struct {
		Name       string
		Descriptor ObjectDescriptor
	}
	saved := make([]savedOutcome, len(outcomes))
	for i, outcome := range outcomes {
		saved[i] = savedOutcome{outcome.Name.String(), outcome.Descriptor}
	}
	if s.write("verified", struct {
		Schema    string
		Outcomes  []savedOutcome
		Ownership json.RawMessage
	}{"DeploymentPolicySeedsVerifiedV1", saved, current.JSON()}) != nil || !s.fresh(ctx, until) || !current.FreshAt(s.last) {
		return fail(nil)
	}
	return outcomes, nil
}
