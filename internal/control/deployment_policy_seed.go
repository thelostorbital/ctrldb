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
	"strings"
	"sync"
	"time"
)

// The production provider must establish original bucket custody/protection,
// initial-bootstrap authority, current permissions, complete spending coverage
// for the exact estimate, and cleanup readiness. This gate is required before
// EACH create. Matching proposed contents alone never grant that authority.
// The report callback is synchronous with the gate call and supplies fixed
// local phase names only; the controller allowlists them before displaying.
type deploymentPolicySeedGate interface {
	RevalidatePolicySeeds(context.Context, DeploymentApproval, OwnershipEvidence, int64, func(string)) ([]byte, time.Time, error)
}

type deploymentPolicySeedStore interface {
	// Ordered as manifest-approved then cost-ceiling; nil means absent.
	// One provider observation must verify the pair and its original generations.
	ReadPolicySeeds(context.Context) ([2]*StoredObject, error)
	// Create returns a descriptor only after reading the created object back
	// exactly; the step does not read it again.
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

// policySeedAbsenceRefusal names, in fixed local text only, which check
// refused the initial absence read: an existing seed object, the store's read
// (with its custody refresh reason when that is on the diagnostics
// allowlist), the ownership-bound work, or the step's own freshness
// afterwards. Provider text never reaches it: the work error is the owned-work
// stage message.
func policySeedAbsenceRefusal(work, read error, present bool) string {
	var reason interface{ DiagnosticReason() string }
	// Only duringWork's own fixed message is echoed; any other error that
	// wraps ErrInvalidBootstrapRecord is reported generically.
	const ownedWork = "deployment provider work incomplete at "
	owned := ""
	if work != nil && errors.Is(work, ErrInvalidBootstrapRecord) {
		if text := strings.TrimPrefix(work.Error(), ErrInvalidBootstrapRecord.Error()+": "); strings.HasPrefix(text, ownedWork) {
			owned = text
		}
	}
	// When ownership supervision stopped the work, the read failed only
	// because it was cancelled: name the supervision stage as well.
	supervision := ""
	if owned != "" && !strings.HasPrefix(owned, ownedWork+"provider callback;") {
		supervision = "; " + owned
	}
	switch {
	case present:
		return ": a policy seed object already exists"
	case read != nil && errors.As(read, &reason) && CustodyRefreshDiagnosticReasons[reason.DiagnosticReason()]:
		return ": policy seed read refused (custody refresh: " + reason.DiagnosticReason() + ")" + supervision
	case read != nil:
		return ": policy seed read refused" + supervision
	case owned != "":
		return ": " + owned
	case work != nil:
		return ": ownership-bound work refused"
	default:
		return ": operation no longer current"
	}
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

// CustodyRefreshDiagnosticReasons are the fixed local reasons a lock-store
// custody refresh may report; any other suffix is shown as unrecognized.
var CustodyRefreshDiagnosticReasons = map[string]bool{"caller canceled": true, "refreshed custody not reusable": true, "not started": true, "lock not owned": true, "lock not held": true, "approval or lease expired": true, "full gate": true, "full gate deadline": true, "full gate evidence": true, "ownership changed": true, "lock read": true, "lock replaced": true, "evidence expired before install": true}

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
	// duringWork waits for the callback to return, so these are read after it.
	var readErr error
	present := false
	_, err = s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
		state, err := s.store.ReadPolicySeeds(callCtx)
		if err != nil {
			readErr = err
			return ErrSeedIncompatible
		}
		if state[0] != nil || state[1] != nil {
			present = true
			return ErrSeedIncompatible
		}
		return nil
	})
	if err != nil || !s.fresh(ctx, until) {
		stage += policySeedAbsenceRefusal(err, readErr, present)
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
		stage = "policy admission initial ownership"
		ownership, err := s.owner.Observe(ctx)
		if err != nil {
			return fail(err)
		}
		var receipt []byte
		var admittedUntil time.Time
		initial := ownership
		gateStage := "not started"
		var gateErr error
		report := func(step string) {
			// Only fixed local stages may enter diagnostics. Never include
			// provider errors, arbitrary callback text or receipt contents.
			switch step {
			case "initial ownership freshness", "price validation", "custody refresh", "current ownership observation", "current approval and custody", "same acquisition", "cost ceiling", "final admission deadline and journal":
				gateStage = step
			default:
				if reason, ok := strings.CutPrefix(step, "custody refresh: "); ok && CustodyRefreshDiagnosticReasons[reason] {
					gateStage = step
				} else {
					gateStage = "unrecognized stage"
				}
			}
		}
		ownership, err = s.owner.duringWork(ctx, until, func(callCtx context.Context) error {
			gateStage = "started"
			receipt, admittedUntil, gateErr = s.gate.RevalidatePolicySeeds(callCtx, s.approval, initial, s.estimate, report)
			receipt = bytes.Clone(receipt)
			return gateErr
		})
		if admittedUntil.Before(until) {
			until = admittedUntil
		}
		// duringWork waits for the callback before returning, including
		// cancellation, so its stage and result are safe to inspect here.
		if gateErr != nil {
			stage = "policy admission gate: " + gateStage
			return fail(gateErr)
		}
		if err != nil {
			stage = "policy admission ownership supervision: " + gateStage
			return fail(err)
		}
		stage = "policy admission receipt validation"
		if !validUTC(admittedUntil) || !validUTC(until) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) || !s.fresh(ctx, until) || !ownership.FreshAt(s.last) {
			return fail(err)
		}
		// The earlier seed was created, read back and verified by this run;
		// it is trusted, not re-read, before the next write (owner decision
		// 2026-10-13: each resource is read back once).
		prefix := strconv.Itoa(i)
		if !s.vacant(prefix+".intent", prefix+".result", prefix+".verified", "verified") {
			return fail(nil)
		}
		// Start with current ownership, then supervise the create so read-only
		// probes can overlap renewals without a gap in verified ownership.
		stage = "policy dispatch ownership"
		if ownership, err = s.owner.Observe(ctx); err != nil || !s.fresh(ctx, until) || !ownership.FreshAt(s.last) {
			return fail(err)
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
		// duringWork cancels on any ownership-proof gap; verified renewals may
		// carry the operation forward only within the original admission.
		sent := s.last
		callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(sent))
		stage = "conditional policy create"
		var descriptor ObjectDescriptor
		createErr := ErrSeedIncompatible
		var received time.Time
		_, ownershipErr := s.owner.duringWork(callCtx, dispatchUntil, func(workCtx context.Context) error {
			descriptor, createErr = s.store.Create(workCtx, seed.Name, bytes.Clone(seed.Content))
			received = s.clock().UTC()
			return createErr
		})
		completionContextErr := callCtx.Err()
		cancel()
		if received.IsZero() {
			received = s.clock().UTC()
		}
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
		// Preserve the successful store result even when its enclosing ownership
		// monitor fails. Distinct fixed stages identify the failed boundary without
		// exposing provider errors or confusing an accepted write with a retryable
		// create failure.
		if journalErr != nil {
			stage = "policy create result journal"
			return fail(journalErr)
		}
		if createErr != nil {
			return fail(createErr)
		}
		if ownershipErr != nil {
			stage = "policy create ownership completion"
			return fail(ownershipErr)
		}
		if completionContextErr != nil {
			stage = "policy create context completion"
			return fail(completionContextErr)
		}
		if received.Before(sent) {
			stage = "policy create observation interval"
			return fail(nil)
		}
		if !s.fresh(ctx, dispatchUntil) || s.last.Before(received) {
			stage = "policy create admission completion"
			return fail(ctx.Err())
		}
		if !descriptor.MatchesContent(seed.Content) {
			stage = "policy create descriptor content"
			return fail(nil)
		}
		if descriptor.TimeCreated.Before(sent) || descriptor.TimeCreated.After(received) {
			stage = "policy create descriptor interval"
			return fail(nil)
		}
		stage = "created policy ownership"
		// The store's create already read the object back exactly and
		// re-inspected the pair under the original custody; repeating that
		// inspection held the lock store past a live ownership renewal
		// (2026-10-13). Record the verified creation under current ownership.
		current, err := s.owner.Observe(ctx)
		if err != nil || !s.fresh(ctx, s.approval.ValidUntil()) || !current.FreshAt(s.last) {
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
	stage = "policy pair ownership"
	// Both creations were read back once; the pair is recorded under current
	// ownership without another inspection.
	until = s.approval.ValidUntil()
	current, err := s.owner.Observe(ctx)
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
