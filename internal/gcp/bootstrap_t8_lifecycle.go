// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrBootstrapT8LifecycleRejected = errors.New("gcp bootstrap T8 lifecycle rejected")

type BootstrapT8LifecyclePortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	Network       *NetworkClient
	IAM           *IAMClient
	Run           *RunClient
	Storage       *StorageClient
	ControlStore  control.ControlStore
	Delegate      control.BootstrapLifecycleMutationPort
	Clock         func() time.Time
}

type t8LifecycleObservation struct {
	preflight observation.HarnessPreflight
	resources []control.ExpectedObservationV2
}

// BootstrapT8LifecyclePort is the complete read-only live TEST-ISO gate. It
// proposes evidence only; the coordinator remains the sole owner of the
// pending-to-open control-state CAS and held-lock continuity check.
type BootstrapT8LifecyclePort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	read          *ReadClient
	network       *NetworkClient
	iam           *IAMClient
	run           *RunClient
	storage       *StorageClient
	store         *WipeRuntimeStore
	controlStore  control.ControlStore
	delegate      control.BootstrapLifecycleMutationPort
	clock         func() time.Time
	intent        bootstrap.StepIntent
	resources     []bootstrap.DesiredResource
	mutex         sync.Mutex
	observation   *t8LifecycleObservation
}

var _ control.BootstrapLifecycleMutationPort = (*BootstrapT8LifecyclePort)(nil)

func NewBootstrapT8LifecyclePort(options BootstrapT8LifecyclePortOptions) (*BootstrapT8LifecyclePort, error) {
	if options.Read == nil || options.Network == nil || options.IAM == nil || options.Run == nil ||
		options.Storage == nil || options.ControlStore == nil || options.Delegate == nil || options.Clock == nil {
		return nil, bootstrapT8LifecycleError("options")
	}
	envelope, _, err := control.VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil {
		return nil, bootstrapT8LifecycleError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, bootstrapT8LifecycleError("configuration")
	}
	var intent bootstrap.StepIntent
	for _, candidate := range plan.Intents() {
		if candidate.Kind == bootstrap.IntentIsolationGate {
			if intent.StepID != "" {
				return nil, bootstrapT8LifecycleError("duplicate T8 intent")
			}
			intent = candidate
		}
	}
	if intent.StepID != "t8-isolation-gate" {
		return nil, bootstrapT8LifecycleError("T8 intent")
	}
	byID := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		byID[resource.ID] = resource
	}
	resources := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
	for index, id := range intent.ResourceIDs {
		resource, ok := byID[id]
		if !ok {
			return nil, bootstrapT8LifecycleError("T8 resources")
		}
		resources[index] = resource
	}
	store, err := NewWipeRuntimeStore(options.Storage, WipeRuntimeStoreTarget{
		Account: options.Envelope.ApprovingHuman, Project: options.Configuration.Project(),
		ControlBucket: options.Configuration.ControlBucket(), Environment: options.Configuration.Environment(),
	})
	if err != nil {
		return nil, bootstrapT8LifecycleError("T8 state store")
	}
	return &BootstrapT8LifecyclePort{
		envelope: options.Envelope, configuration: options.Configuration, read: options.Read,
		network: options.Network, iam: options.IAM, run: options.Run, storage: options.Storage,
		store: store, controlStore: options.ControlStore, delegate: options.Delegate,
		clock: options.Clock, intent: intent, resources: resources,
	}, nil
}

func (port *BootstrapT8LifecyclePort) ObserveIntent(
	ctx context.Context,
	stepID string,
	expected []control.ExpectedObservationV2,
) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	if port == nil || ctx == nil {
		return "", time.Time{}, time.Time{}, nil, bootstrapT8LifecycleError("observation context")
	}
	if stepID != port.intent.StepID {
		return port.delegate.ObserveIntent(ctx, stepID, expected)
	}
	if len(expected) != len(port.resources) {
		return "", time.Time{}, time.Time{}, nil, bootstrapT8LifecycleError("observation resource count")
	}
	for index := range expected {
		if !lifecycleStaticObservationMatches(expected[index], port.resources[index]) {
			return "", time.Time{}, time.Time{}, nil, bootstrapT8LifecycleError("observation resource binding")
		}
	}
	preflight, err := port.read.ObserveHarness(ctx, HarnessReadRequest{
		Account: port.envelope.ApprovingHuman, Configuration: port.configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	observed := append([]control.ExpectedObservationV2(nil), expected...)
	for index := range observed {
		fingerprint, err := iamHashCanonical(struct {
			Schema            string                    `json:"schema"`
			PreflightRevision string                    `json:"preflightRevision"`
			Resource          bootstrap.DesiredResource `json:"resource"`
		}{Schema: "ctrldb.ctrlboard.dev/t8-claim-observation/v1", PreflightRevision: preflight.Revision(), Resource: port.resources[index]})
		if err != nil {
			return "", time.Time{}, time.Time{}, nil, bootstrapT8LifecycleError("observation fingerprint")
		}
		observed[index].ObservationClass = control.ObservationPartial
		observed[index].ObservationFingerprint = fingerprint
	}
	current := &t8LifecycleObservation{preflight: preflight, resources: observed}
	port.mutex.Lock()
	port.observation = current
	port.mutex.Unlock()
	return preflight.Revision(), preflight.ObservedAt(), preflight.ValidUntil(), append([]control.ExpectedObservationV2(nil), observed...), nil
}

func (port *BootstrapT8LifecyclePort) ExecuteClaimedStep(ctx context.Context, claim control.VerifiedPhaseClaim) (control.ClaimedStepObservation, error) {
	if port == nil || ctx == nil {
		return control.ClaimedStepObservation{}, bootstrapT8LifecycleError("execution context")
	}
	if claim.Record.StepID == port.intent.StepID {
		return control.ClaimedStepObservation{}, bootstrapT8LifecycleError("T8 requires ExecuteT8")
	}
	return port.delegate.ExecuteClaimedStep(ctx, claim)
}

func (port *BootstrapT8LifecyclePort) ExecuteT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	if port == nil || ctx == nil || claim.Record.StepID != port.intent.StepID {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, bootstrapT8LifecycleError("T8 execution context")
	}
	current, err := port.claimObservation(claim)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(port.intent.TimeoutSeconds)*time.Second)
	defer cancel()
	account := port.envelope.ApprovingHuman
	network, err := port.network.verifyNetworkForT8(stepContext, claim, port.envelope, NetworkTarget{
		Account: account, Configuration: port.configuration, Preflight: current.preflight,
	})
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	iam, err := port.iam.verifyIdentitiesForT8(stepContext, claim, port.envelope, IAMTarget{
		Account: account, Configuration: port.configuration,
	}, current.preflight)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	storage, err := port.storage.verifyStorageForT8(stepContext, claim, port.envelope, StorageTarget{
		Account: account, Configuration: port.configuration,
	}, current.preflight)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	wipe, err := port.run.verifyWipeForT8(stepContext, claim, port.envelope, port.configuration, current.preflight, port.store)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	global, err := port.run.verifyGlobalIsolationForT8(stepContext, claim, port.envelope, port.configuration, current.preflight)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	harness, err := port.store.LoadHarnessState(stepContext)
	if err != nil || harness.IntegritySHA256() != wipe.harnessState || !port.matchesPendingHarness(harness) {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, bootstrapT8LifecycleError("T8 pending harness")
	}
	controlRevision, err := port.verifyControlState(stepContext, claim)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	evidence, revision, err := port.composeEvidence(current.preflight, network, iam, storage, wipe, global, harness.IntegritySHA256(), controlRevision)
	if err != nil {
		return control.ClaimedStepObservation{}, isolation.T8Evidence{}, err
	}
	resources := make([]control.BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		descriptor, err := iamHashCanonical(struct {
			T8Revision string `json:"t8Revision"`
			ResourceID string `json:"resourceId"`
		}{T8Revision: revision, ResourceID: expected.ResourceID})
		if err != nil {
			return control.ClaimedStepObservation{}, isolation.T8Evidence{}, bootstrapT8LifecycleError("T8 result descriptor")
		}
		resources[index] = control.BootstrapResultResourceV1{
			ResourceID: expected.ResourceID, ProviderID: expected.ProviderID, Outcome: control.ResultDesired,
			ObservedStateFingerprint: expected.DesiredStateFingerprint, ProviderDescriptorSHA256: descriptor,
		}
	}
	return control.ClaimedStepObservation{Resources: resources}, evidence, nil
}

func (port *BootstrapT8LifecyclePort) claimObservation(claim control.VerifiedPhaseClaim) (t8LifecycleObservation, error) {
	port.mutex.Lock()
	current := port.observation
	port.mutex.Unlock()
	now := port.clock().UTC()
	if current == nil || !current.preflight.FreshAt(now) ||
		claim.Record.ObservationRevision != current.preflight.Revision() ||
		!claim.Record.ObservedAt.Equal(current.preflight.ObservedAt()) ||
		!claim.Record.ObservationValidUntil.Equal(current.preflight.ValidUntil()) ||
		!slices.Equal(claim.Record.Resources, current.resources) {
		return t8LifecycleObservation{}, bootstrapT8LifecycleError("T8 claim observation")
	}
	return t8LifecycleObservation{preflight: current.preflight, resources: append([]control.ExpectedObservationV2(nil), current.resources...)}, nil
}

func (port *BootstrapT8LifecyclePort) matchesPendingHarness(state isolation.HarnessStateV1) bool {
	plan, err := bootstrap.ParseCompiledPlan(port.envelope.Plan)
	if err != nil {
		return false
	}
	fingerprints, err := bootstrap.HarnessFingerprints(plan)
	if err != nil {
		return false
	}
	var bootstrapSteps, rollbackSteps []string
	for _, intent := range plan.Intents() {
		bootstrapSteps = append(bootstrapSteps, intent.StepID)
	}
	for _, step := range plan.Plan().Steps {
		if step.FailureBehavior == domain.FailureRollback {
			rollbackSteps = append(rollbackSteps, step.ID)
		}
	}
	slices.Sort(bootstrapSteps)
	slices.Sort(rollbackSteps)
	expected, err := isolation.NewPendingHarnessStateV1(isolation.HarnessStateSeed{
		ProjectID: port.envelope.Project, Environment: port.envelope.Environment, EnvironmentClass: "disposable",
		ManifestHash: plan.Binding().ManifestHash,
		ApprovedPlan: isolation.PlanIdentity{ID: port.envelope.PlanID, Hash: port.envelope.PlanV1Hash},
		OperationID:  port.envelope.OperationID, BootstrapEnvelopeHash: port.envelope.EnvelopeSHA256,
		ControlRecordGeneration: state.ControlRecordGeneration(), Resources: fingerprints,
		CleanupCapabilities: plan.CleanupCapabilities(), BootstrapSteps: bootstrapSteps, RollbackSteps: rollbackSteps,
		ApprovedAt: port.envelope.Approval.ApprovedAt, ApprovalValidUntil: port.envelope.Approval.ValidUntil,
	})
	return err == nil && state.IntegritySHA256() == expected.IntegritySHA256()
}

func (port *BootstrapT8LifecyclePort) composeEvidence(
	preflight observation.HarnessPreflight,
	network networkT8Evidence,
	iam iamT8IdentityEvidence,
	storage storageT8Evidence,
	wipe runT8Evidence,
	global isolationT8Evidence,
	harnessState string,
	controlRevision string,
) (isolation.T8Evidence, string, error) {
	observedAt := latestT8Instant(preflight.ObservedAt(), network.observedAt, iam.observedAt, storage.observedAt, wipe.observedAt, global.observedAt)
	validUntil := earliestVerifiedClaimDeadline(preflight.ValidUntil(), network.validUntil, iam.validUntil, storage.validUntil, wipe.validUntil, global.validUntil)
	state := struct {
		Schema             string `json:"schema"`
		PreflightRevision  string `json:"preflightRevision"`
		NetworkRevision    string `json:"networkRevision"`
		IAMRevision        string `json:"iamRevision"`
		PermissionRevision string `json:"permissionRevision"`
		StorageRevision    string `json:"storageRevision"`
		WipeRevision       string `json:"wipeRevision"`
		IsolationRevision  string `json:"isolationRevision"`
		HarnessState       string `json:"harnessState"`
		ControlRevision    string `json:"controlRevision"`
	}{
		Schema: "ctrldb.ctrlboard.dev/t8-complete-evidence/v1", PreflightRevision: preflight.Revision(),
		NetworkRevision: network.stateRevision, IAMRevision: iam.stateRevision, PermissionRevision: iam.permissions.Revision,
		StorageRevision: storage.stateRevision, WipeRevision: wipe.stateRevision,
		IsolationRevision: global.stateRevision, HarnessState: harnessState, ControlRevision: controlRevision,
	}
	for _, digest := range []string{state.PreflightRevision, state.NetworkRevision, state.IAMRevision, state.PermissionRevision,
		state.StorageRevision, state.WipeRevision, state.IsolationRevision, state.HarnessState, state.ControlRevision} {
		if !iamSHA256Pattern.MatchString(digest) {
			return isolation.T8Evidence{}, "", bootstrapT8LifecycleError("T8 component revision")
		}
	}
	if !iamValidUTC(observedAt) || !iamValidUTC(validUntil) || !observedAt.Before(validUntil) ||
		!port.clock().UTC().Before(validUntil) {
		return isolation.T8Evidence{}, "", bootstrapT8LifecycleError("T8 evidence freshness")
	}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return isolation.T8Evidence{}, "", bootstrapT8LifecycleError("T8 evidence revision")
	}
	return isolation.T8Evidence{Revision: revision, ObservedAt: observedAt, ValidUntil: validUntil}, revision, nil
}

func (port *BootstrapT8LifecyclePort) verifyControlState(ctx context.Context, claim control.VerifiedPhaseClaim) (string, error) {
	if claim.Record.Authority.Lock == nil || claim.Record.Authority.LockRef == "" || claim.Record.Authority.LockSHA256 == "" {
		return "", bootstrapT8LifecycleError("T8 lock authority")
	}
	name, err := control.LockObjectName(port.envelope.Environment)
	if err != nil || name.String() != claim.Record.Authority.LockRef {
		return "", bootstrapT8LifecycleError("T8 lock name")
	}
	object, err := port.controlStore.Read(ctx, name)
	currentDescriptor := control.ProviderDescriptor(object.Descriptor)
	if err != nil || currentDescriptor.Generation < claim.Record.Authority.Lock.Generation ||
		!object.Descriptor.MatchesContent(object.Content) {
		return "", bootstrapT8LifecycleError("T8 lock descriptor")
	}
	lock, err := control.ParseLockRecordV2(object.Content)
	now := port.clock().UTC()
	if err != nil || lock.State != control.LockStateHeld ||
		lock.Project != port.envelope.Project || lock.Environment != port.envelope.Environment ||
		lock.WorkflowID != port.envelope.WorkflowID || lock.OperationID != port.envelope.OperationID ||
		lock.PlanID != port.envelope.PlanID || lock.PlanV1Hash != port.envelope.PlanV1Hash ||
		lock.PlanDocumentSHA256 != port.envelope.PlanDocumentSHA256 || lock.ContractHash != port.envelope.ContractHash ||
		lock.EnvelopeSHA256 != port.envelope.EnvelopeSHA256 || lock.EnvelopeBindingSHA256 != port.envelope.EnvelopeBindingSHA256 ||
		lock.AcquisitionID != claim.Record.Authority.AcquisitionID || lock.Holder == nil || lock.Holder.SessionID != claim.Record.Authority.HolderSessionID ||
		lock.LeaseUntil == nil || lock.AuthorizationValidUntil == nil || !now.Before(*lock.LeaseUntil) || !now.Before(*lock.AuthorizationValidUntil) {
		return "", bootstrapT8LifecycleError("T8 held lock")
	}
	seeds, err := control.VerifyControlSeedsV2(ctx, port.controlStore, port.envelope)
	if err != nil || len(seeds) != 3 {
		return "", bootstrapT8LifecycleError("T8 control seeds")
	}
	type seedProof struct {
		Name       string                             `json:"name"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
	}
	seedState := make([]seedProof, len(seeds))
	for index, seed := range seeds {
		seedState[index].Name = seed.Name.String()
		seedState[index].Descriptor = control.ProviderDescriptor(seed.Descriptor)
	}
	return iamHashCanonical(struct {
		Lock  control.ProviderObjectDescriptorV1 `json:"lock"`
		Seeds []seedProof                        `json:"seeds"`
	}{Lock: currentDescriptor, Seeds: seedState})
}

func latestT8Instant(values ...time.Time) time.Time {
	latest := values[0]
	for _, value := range values[1:] {
		if value.After(latest) {
			latest = value
		}
	}
	return latest
}

func (port *BootstrapT8LifecyclePort) Document(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2) error {
	return port.delegate.Document(ctx, envelope, lock)
}

func (port *BootstrapT8LifecyclePort) ProviderQuiescent(ctx context.Context) (bool, error) {
	return port.delegate.ProviderQuiescent(ctx)
}

func (port *BootstrapT8LifecyclePort) Finalize(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2, release control.RecordRefV1) error {
	return port.delegate.Finalize(ctx, envelope, lock, release)
}

func bootstrapT8LifecycleError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapT8LifecycleRejected, source)
}
