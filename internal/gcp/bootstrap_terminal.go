// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// BootstrapTerminalOptions supplies the final read-only provider boundary.
// The coordinator owns local documents, lock release, and the final audit write.
type BootstrapTerminalOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	AuditStore    control.AuditEvidenceStore
	ControlStore  control.ControlStore
	Clock         func() time.Time
}

type BootstrapTerminalPort struct {
	options BootstrapTerminalOptions
	plan    bootstrap.CompiledPlan
}

func NewBootstrapTerminalPort(options BootstrapTerminalOptions) (*BootstrapTerminalPort, error) {
	if options.Read == nil || options.AuditStore == nil || options.ControlStore == nil || options.Clock == nil {
		return nil, lifecycleError("terminal options")
	}
	encoded, err := json.Marshal(options.Envelope)
	if err != nil {
		return nil, lifecycleError("terminal envelope")
	}
	// Verify the original seal and detach caller-owned slices before retaining it.
	envelope, err := control.ParseBootstrapEnvelopeV2(encoded)
	if err != nil {
		return nil, lifecycleError("terminal envelope encoding")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, envelope.ApprovingHuman) {
		return nil, lifecycleError("terminal configuration")
	}
	return &BootstrapTerminalPort{options: options, plan: plan}, nil
}

func (port *BootstrapTerminalPort) ObserveIntent(ctx context.Context, stepID string, expected []control.ExpectedObservationV2) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	reject := func() (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
		return "", time.Time{}, time.Time{}, nil, lifecycleError("terminal observation")
	}
	if port == nil || ctx == nil {
		return reject()
	}
	var intent bootstrap.StepIntent
	for _, candidate := range port.plan.Intents() {
		if candidate.StepID == stepID {
			intent = candidate
		}
	}
	if (intent.Kind != bootstrap.IntentSeedControl && intent.Kind != bootstrap.IntentLockContinuity && intent.Kind != bootstrap.IntentLockRelease) || len(expected) != len(intent.ResourceIDs) {
		return reject()
	}
	desired := make(map[string]bootstrap.DesiredResource)
	for _, resource := range port.plan.DesiredResources() {
		desired[resource.ID] = resource
	}
	for index, id := range intent.ResourceIDs {
		resource, exists := desired[id]
		if !exists || !lifecycleStaticObservationMatches(expected[index], resource) {
			return reject()
		}
	}
	preflight, err := port.options.Read.ObserveHarness(ctx, port.readRequest())
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	observations := append([]control.ExpectedObservationV2(nil), expected...)
	for index, id := range intent.ResourceIDs {
		name, err := port.controlName(id)
		if err != nil || desired[id].Name != name.String() {
			return reject()
		}
		object, readErr := port.options.ControlStore.Read(ctx, name)
		if intent.Kind == bootstrap.IntentSeedControl {
			// This is the clean path only. Existing or partially created seeds
			// require investigation; their presence cannot authorize replay.
			if !errors.Is(readErr, control.ErrObjectNotFound) {
				return reject()
			}
			observations[index].ObservationClass = control.ObservationAbsent
		} else {
			lock, parseErr := control.ParseLockRecordV2(object.Content)
			if readErr != nil || parseErr != nil || !object.Descriptor.MatchesContent(object.Content) || !port.heldLockMatches(lock) {
				return reject()
			}
			observations[index].ObservationClass = control.ObservationPartial
		}
		fingerprint, err := iamHashCanonical(struct {
			Schema     string                   `json:"schema"`
			Resource   string                   `json:"resource"`
			Class      string                   `json:"class"`
			Descriptor control.ObjectDescriptor `json:"descriptor"`
		}{"ctrldb.ctrlboard.dev/bootstrap-terminal-observation/v1", id, observations[index].ObservationClass, object.Descriptor})
		if err != nil {
			return reject()
		}
		observations[index].ObservationFingerprint = fingerprint
	}
	now := port.options.Clock().UTC()
	if now.Before(preflight.ObservedAt()) || !now.Before(preflight.ValidUntil()) {
		return reject()
	}
	return preflight.Revision(), preflight.ObservedAt(), preflight.ValidUntil(), observations, nil
}

func (port *BootstrapTerminalPort) controlName(id string) (control.ControlObjectName, error) {
	env := port.options.Envelope.Environment
	switch id {
	case "control-adoption":
		return control.AdoptionObjectName(env)
	case "control-approved-policy":
		return control.ApprovedPolicyObjectName(env)
	case "control-cost-ceiling":
		return control.CostCeilingObjectName(env)
	case "environment-lock":
		return control.LockObjectName(env)
	default:
		return control.ControlObjectName{}, lifecycleError("terminal resource")
	}
}

func (port *BootstrapTerminalPort) heldLockMatches(lock control.LockRecordV2) bool {
	envelope, now := port.options.Envelope, port.options.Clock().UTC()
	return lock.State == control.LockStateHeld && lock.Project == envelope.Project && lock.Environment == envelope.Environment &&
		lock.WorkflowID == envelope.WorkflowID && lock.OperationID == envelope.OperationID && lock.PlanID == envelope.PlanID &&
		lock.PlanV1Hash == envelope.PlanV1Hash && lock.PlanDocumentSHA256 == envelope.PlanDocumentSHA256 &&
		lock.ContractHash == envelope.ContractHash && lock.EnvelopeSHA256 == envelope.EnvelopeSHA256 &&
		lock.EnvelopeBindingSHA256 == envelope.EnvelopeBindingSHA256 && lock.Holder != nil && lock.Holder.Account == envelope.ApprovingHuman &&
		lock.LeaseUntil != nil && now.Before(*lock.LeaseUntil) && lock.AuthorizationValidUntil != nil && now.Before(*lock.AuthorizationValidUntil)
}

func (*BootstrapTerminalPort) ExecuteClaimedStep(context.Context, control.VerifiedPhaseClaim) (control.ClaimedStepObservation, error) {
	return control.ClaimedStepObservation{}, lifecycleError("terminal does not dispatch mutations")
}

func (*BootstrapTerminalPort) ExecuteT8(context.Context, control.VerifiedPhaseClaim) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	return control.ClaimedStepObservation{}, isolation.T8Evidence{}, lifecycleError("T8 provider layer required")
}

func (port *BootstrapTerminalPort) Document(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2) error {
	if port == nil || ctx == nil || envelope.EnvelopeSHA256 != port.options.Envelope.EnvelopeSHA256 {
		return lifecycleError("terminal document binding")
	}
	if sealed, _, err := control.VerifyBootstrapEnvelopeV2(envelope); err != nil || sealed.EnvelopeSHA256 != port.options.Envelope.EnvelopeSHA256 {
		return lifecycleError("terminal document envelope")
	}
	name, err := control.LockObjectName(envelope.Environment)
	if err != nil {
		return err
	}
	current, err := port.options.ControlStore.Read(ctx, name)
	if err != nil || control.ProviderDescriptor(current.Descriptor) != lock.Descriptor || !current.Descriptor.MatchesContent(lock.Bytes) || !bytes.Equal(current.Content, lock.Bytes) {
		return lifecycleError("terminal document lock changed")
	}
	record, err := control.ParseLockRecordV2(current.Content)
	if err != nil || record.RecordSHA256 != lock.SHA256 || record.Project != envelope.Project || record.Environment != envelope.Environment ||
		(record.State != control.LockStateReleased && !port.heldLockMatches(record)) {
		return lifecycleError("terminal document lock")
	}
	_, err = control.VerifyControlSeedsV2(ctx, port.options.ControlStore, port.options.Envelope)
	return err
}

func (port *BootstrapTerminalPort) ProviderQuiescent(ctx context.Context) (bool, error) {
	if port == nil || ctx == nil {
		return false, lifecycleError("terminal activity context")
	}
	activity, err := port.options.Read.ObserveBootstrapActivity(ctx, port.readRequest())
	if err != nil {
		return false, err
	}
	now := port.options.Clock().UTC()
	if !activity.Sealed() || now.Before(activity.ObservedAt) || !now.Before(activity.ValidUntil) {
		return false, lifecycleError("terminal activity expired")
	}
	return activity.Quiescent, nil
}

func (port *BootstrapTerminalPort) Finalize(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2, release control.RecordRefV1) error {
	if err := port.Document(ctx, envelope, lock); err != nil {
		return err
	}
	if lock.Record.State != control.LockStateReleased {
		return lifecycleError("terminal lock not released")
	}
	quiescent, err := port.ProviderQuiescent(ctx)
	if err != nil {
		return err
	}
	if !quiescent {
		return lifecycleError("terminal provider active")
	}
	terminal, err := control.ReconstructCleanBootstrapV2(ctx, port.options.AuditStore, port.options.ControlStore, port.options.Envelope)
	if err != nil || terminal.ReleaseResult != release || terminal.FinalLock.Descriptor != lock.Descriptor || !bytes.Equal(terminal.FinalLock.Bytes, lock.Bytes) {
		return lifecycleError("terminal release lineage")
	}
	return nil
}

func (port *BootstrapTerminalPort) readRequest() HarnessReadRequest {
	return HarnessReadRequest{Account: port.options.Envelope.ApprovingHuman, Configuration: port.options.Configuration, RequiredAPIs: bootstrap.RequiredAPIs()}
}

var _ control.BootstrapLifecycleMutationPort = (*BootstrapTerminalPort)(nil)
