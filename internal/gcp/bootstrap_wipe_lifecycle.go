// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

var ErrBootstrapWipeLifecycleRejected = errors.New("gcp bootstrap wipe lifecycle rejected")

type BootstrapWipeLifecyclePortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Run           *RunClient
	Storage       *StorageClient
	Delegate      control.BootstrapLifecycleMutationPort
	Clock         func() time.Time
}

type wipeLifecycleObservation struct {
	revision   string
	observedAt time.Time
	validUntil time.Time
	resources  []control.ExpectedObservationV2
	job        RunJobObservation
	scheduler  SchedulerJobObservation
}

// BootstrapWipeLifecyclePort owns T7. It is intentionally create-only: any
// preexisting job or scheduler, including exact desired state, blocks rather
// than being adopted or updated.
type BootstrapWipeLifecyclePort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	run           *RunClient
	store         *WipeRuntimeStore
	delegate      control.BootstrapLifecycleMutationPort
	clock         func() time.Time
	intent        bootstrap.StepIntent
	resources     []bootstrap.DesiredResource
	desired       bootstrap.HarnessDesiredState
	mutex         sync.Mutex
	observation   *wipeLifecycleObservation
}

var _ control.BootstrapLifecycleMutationPort = (*BootstrapWipeLifecyclePort)(nil)

func NewBootstrapWipeLifecyclePort(options BootstrapWipeLifecyclePortOptions) (*BootstrapWipeLifecyclePort, error) {
	if options.Run == nil || options.Storage == nil || options.Delegate == nil || options.Clock == nil {
		return nil, bootstrapWipeLifecycleError("options")
	}
	envelope, _, err := control.VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil {
		return nil, bootstrapWipeLifecycleError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, bootstrapWipeLifecycleError("configuration")
	}
	var intent bootstrap.StepIntent
	for _, candidate := range plan.Intents() {
		if candidate.Kind == bootstrap.IntentNightlyWipe {
			if intent.StepID != "" {
				return nil, bootstrapWipeLifecycleError("duplicate T7 intent")
			}
			intent = candidate
		}
	}
	if intent.StepID != "t7-nightly-wipe" {
		return nil, bootstrapWipeLifecycleError("T7 intent")
	}
	byID := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		byID[resource.ID] = resource
	}
	resources := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
	for index, id := range intent.ResourceIDs {
		resource, ok := byID[id]
		if !ok {
			return nil, bootstrapWipeLifecycleError("T7 resources")
		}
		resources[index] = resource
	}
	if len(resources) != 2 || resources[0].Kind != bootstrap.ResourceRunJob || resources[1].Kind != bootstrap.ResourceSchedulerJob {
		return nil, bootstrapWipeLifecycleError("T7 resource order")
	}
	store, err := NewWipeRuntimeStore(options.Storage, WipeRuntimeStoreTarget{
		Account: options.Envelope.ApprovingHuman, Project: options.Configuration.Project(),
		ControlBucket: options.Configuration.ControlBucket(), Environment: options.Configuration.Environment(),
	})
	if err != nil {
		return nil, bootstrapWipeLifecycleError("T7 store")
	}
	return &BootstrapWipeLifecyclePort{
		envelope: options.Envelope, configuration: options.Configuration, run: options.Run, store: store,
		delegate: options.Delegate, clock: options.Clock, intent: intent, resources: resources, desired: plan.DesiredState(),
	}, nil
}

func (port *BootstrapWipeLifecyclePort) ObserveIntent(ctx context.Context, stepID string, expected []control.ExpectedObservationV2) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	if port == nil || ctx == nil {
		return "", time.Time{}, time.Time{}, nil, bootstrapWipeLifecycleError("observation context")
	}
	if stepID != port.intent.StepID {
		return port.delegate.ObserveIntent(ctx, stepID, expected)
	}
	if len(expected) != 2 {
		return "", time.Time{}, time.Time{}, nil, bootstrapWipeLifecycleError("observation resource count")
	}
	for index := range expected {
		if !lifecycleStaticObservationMatches(expected[index], port.resources[index]) {
			return "", time.Time{}, time.Time{}, nil, bootstrapWipeLifecycleError("observation resource binding")
		}
	}
	jobSpec, err := RunJobSpecFromDesired(port.desired)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	schedulerSpec, err := SchedulerJobSpecFromDesired(port.desired)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	job, err := port.run.ObserveJobForBootstrap(ctx, jobSpec)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	scheduler, err := port.run.ObserveSchedulerForBootstrap(ctx, schedulerSpec)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	observed := append([]control.ExpectedObservationV2(nil), expected...)
	observed[0], err = wipeExpectedObservation(observed[0], job.Present, job.Matches, job)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	observed[1], err = wipeExpectedObservation(observed[1], scheduler.Present, scheduler.Matches, scheduler)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	revision, err := iamHashCanonical(struct {
		Job       RunJobObservation       `json:"job"`
		Scheduler SchedulerJobObservation `json:"scheduler"`
	}{Job: job, Scheduler: scheduler})
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, bootstrapWipeLifecycleError("observation revision")
	}
	now := port.clock().UTC()
	validUntil := now.Add(2 * time.Minute)
	if deadline := port.envelope.Approval.ValidUntil; deadline.Before(validUntil) {
		validUntil = deadline
	}
	if now.IsZero() || !now.Before(validUntil) {
		return "", time.Time{}, time.Time{}, nil, bootstrapWipeLifecycleError("observation freshness")
	}
	current := &wipeLifecycleObservation{revision: revision, observedAt: now, validUntil: validUntil, resources: observed, job: job, scheduler: scheduler}
	port.mutex.Lock()
	port.observation = current
	port.mutex.Unlock()
	return revision, now, validUntil, append([]control.ExpectedObservationV2(nil), observed...), nil
}

func wipeExpectedObservation(base control.ExpectedObservationV2, present, matches bool, descriptor any) (control.ExpectedObservationV2, error) {
	class := control.ObservationAbsent
	if present {
		class = control.ObservationPartial
		if matches {
			class = control.ObservationDesired
		}
	}
	fingerprint, err := iamHashCanonical(struct {
		Class      string `json:"class"`
		Descriptor any    `json:"descriptor"`
	}{Class: class, Descriptor: descriptor})
	if err != nil {
		return control.ExpectedObservationV2{}, bootstrapWipeLifecycleError("resource observation")
	}
	base.ObservationClass, base.ObservationFingerprint = class, fingerprint
	return base, nil
}

func (port *BootstrapWipeLifecyclePort) ExecuteClaimedStep(ctx context.Context, claim control.VerifiedPhaseClaim) (control.ClaimedStepObservation, error) {
	if port == nil || ctx == nil {
		return control.ClaimedStepObservation{}, bootstrapWipeLifecycleError("execution context")
	}
	if claim.Record.StepID != port.intent.StepID {
		return port.delegate.ExecuteClaimedStep(ctx, claim)
	}
	current, err := port.claimObservation(claim)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	if current.job.Present || current.scheduler.Present || claim.Record.Resources[0].ObservationClass != control.ObservationAbsent ||
		claim.Record.Resources[1].ObservationClass != control.ObservationAbsent {
		return control.ClaimedStepObservation{}, bootstrapWipeLifecycleError("create-only absence")
	}
	authorization, intent, resources, err := port.run.authorizeVerifiedClaim(claim, port.envelope)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	jobSpec, err := RunJobSpecFromDesired(port.desired)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	schedulerSpec, err := SchedulerJobSpecFromDesired(port.desired)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	job, err := port.run.CreateJob(ctx, authorization, intent, resources[0], current.job, jobSpec)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	state, err := port.store.LoadHarnessState(ctx)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	if _, _, err := port.run.ExecuteJobFirstRun(ctx, authorization, intent, resources[0], job, jobSpec, port.store, state.IntegritySHA256()); err != nil {
		return control.ClaimedStepObservation{}, err
	}
	scheduler, err := port.run.CreateSchedulerJob(ctx, authorization, intent, resources, current.scheduler, schedulerSpec)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	jobDescriptor, err := iamHashCanonical(job)
	if err != nil {
		return control.ClaimedStepObservation{}, bootstrapWipeLifecycleError("job result descriptor")
	}
	schedulerDescriptor, err := iamHashCanonical(scheduler)
	if err != nil {
		return control.ClaimedStepObservation{}, bootstrapWipeLifecycleError("scheduler result descriptor")
	}
	return control.ClaimedStepObservation{Resources: []control.BootstrapResultResourceV1{
		{ResourceID: resources[0].ID, ProviderID: resources[0].ProviderID, Outcome: control.ResultCreated,
			ObservedStateFingerprint: resources[0].DesiredStateFingerprint, ProviderDescriptorSHA256: jobDescriptor},
		{ResourceID: resources[1].ID, ProviderID: resources[1].ProviderID, Outcome: control.ResultCreated,
			ObservedStateFingerprint: resources[1].DesiredStateFingerprint, ProviderDescriptorSHA256: schedulerDescriptor},
	}}, nil
}

func (port *BootstrapWipeLifecyclePort) claimObservation(claim control.VerifiedPhaseClaim) (*wipeLifecycleObservation, error) {
	port.mutex.Lock()
	current := port.observation
	port.mutex.Unlock()
	now := port.clock().UTC()
	if current == nil || now.Before(current.observedAt) || !now.Before(current.validUntil) || claim.Record.ObservationRevision != current.revision ||
		!claim.Record.ObservedAt.Equal(current.observedAt) || !claim.Record.ObservationValidUntil.Equal(current.validUntil) ||
		len(claim.Record.Resources) != len(current.resources) {
		return nil, bootstrapWipeLifecycleError("claim observation")
	}
	for index := range current.resources {
		if claim.Record.Resources[index] != current.resources[index] {
			return nil, bootstrapWipeLifecycleError("claim observation resources")
		}
	}
	return current, nil
}

func (port *BootstrapWipeLifecyclePort) ExecuteT8(ctx context.Context, claim control.VerifiedPhaseClaim) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	return port.delegate.ExecuteT8(ctx, claim)
}

func (port *BootstrapWipeLifecyclePort) Document(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2) error {
	return port.delegate.Document(ctx, envelope, lock)
}

func (port *BootstrapWipeLifecyclePort) ProviderQuiescent(ctx context.Context) (bool, error) {
	return port.delegate.ProviderQuiescent(ctx)
}

func (port *BootstrapWipeLifecyclePort) Finalize(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2, release control.RecordRefV1) error {
	return port.delegate.Finalize(ctx, envelope, lock, release)
}

func bootstrapWipeLifecycleError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapWipeLifecycleRejected, source)
}
