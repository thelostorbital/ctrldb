// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrBootstrapStorageLifecycleRejected = errors.New("gcp bootstrap storage lifecycle rejected")

type BootstrapStorageLifecyclePortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	Storage       *StorageClient
	ControlStore  control.ControlStore
	Delegate      control.BootstrapLifecycleMutationPort
	Clock         func() time.Time
}

type storageLifecycleObservation struct {
	preflight   observation.HarnessPreflight
	resources   []control.ExpectedObservationV2
	descriptors map[string]string
}

// BootstrapStorageLifecyclePort owns verified K1b, K3, and T6 execution and
// delegates T7-T8 plus terminal concerns to the next composition layer.
type BootstrapStorageLifecyclePort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	read          *ReadClient
	storage       *StorageClient
	controlStore  control.ControlStore
	delegate      control.BootstrapLifecycleMutationPort
	clock         func() time.Time
	intents       map[string]bootstrap.StepIntent
	resources     map[string]bootstrap.DesiredResource
	mutex         sync.Mutex
	observations  map[string]storageLifecycleObservation
}

var _ control.BootstrapLifecycleMutationPort = (*BootstrapStorageLifecyclePort)(nil)

func NewBootstrapStorageLifecyclePort(options BootstrapStorageLifecyclePortOptions) (*BootstrapStorageLifecyclePort, error) {
	if options.Read == nil || options.Storage == nil || options.ControlStore == nil || options.Delegate == nil || options.Clock == nil {
		return nil, bootstrapStorageLifecycleError("options")
	}
	envelope, _, err := control.VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil {
		return nil, bootstrapStorageLifecycleError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, bootstrapStorageLifecycleError("configuration")
	}
	intents := make(map[string]bootstrap.StepIntent, len(plan.Intents()))
	for _, intent := range plan.Intents() {
		intents[intent.StepID] = intent
	}
	resources := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		resources[resource.ID] = resource
	}
	return &BootstrapStorageLifecyclePort{
		envelope: options.Envelope, configuration: options.Configuration, read: options.Read, storage: options.Storage,
		controlStore: options.ControlStore,
		delegate:     options.Delegate, clock: options.Clock, intents: intents, resources: resources,
		observations: make(map[string]storageLifecycleObservation),
	}, nil
}

func (port *BootstrapStorageLifecyclePort) ObserveIntent(
	ctx context.Context,
	stepID string,
	expected []control.ExpectedObservationV2,
) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	if port == nil || ctx == nil {
		return "", time.Time{}, time.Time{}, nil, bootstrapStorageLifecycleError("observation context")
	}
	intent, supported := port.supportedIntent(stepID)
	if !supported {
		intent, supported = port.intents[stepID]
		if !supported || (intent.Kind != bootstrap.IntentControlBucket && intent.Kind != bootstrap.IntentBootstrapLock && intent.Kind != bootstrap.IntentLockAdoption) {
			return port.delegate.ObserveIntent(ctx, stepID, expected)
		}
	}
	desired, err := port.intentResources(intent, expected)
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	preflight, err := port.read.ObserveHarness(ctx, HarnessReadRequest{
		Account: port.envelope.ApprovingHuman, Configuration: port.configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		return "", time.Time{}, time.Time{}, nil, err
	}
	observed := make([]control.ExpectedObservationV2, len(expected))
	descriptors := make(map[string]string)
	for index := range expected {
		switch desired[index].Kind {
		case bootstrap.ResourceBucket:
			observed[index], err = storageLifecycleResourceObservation(expected[index], desired[index], preflight)
		case bootstrap.ResourceControlObject:
			var descriptor string
			observed[index], descriptor, err = port.controlResourceObservation(ctx, expected[index], desired[index])
			if descriptor != "" {
				descriptors[desired[index].ID] = descriptor
			}
		default:
			err = bootstrapStorageLifecycleError("resource kind")
		}
		if err != nil {
			return "", time.Time{}, time.Time{}, nil, err
		}
	}
	port.mutex.Lock()
	port.observations[stepID] = storageLifecycleObservation{
		preflight: preflight, resources: append([]control.ExpectedObservationV2(nil), observed...), descriptors: descriptors,
	}
	port.mutex.Unlock()
	return preflight.Revision(), preflight.ObservedAt(), preflight.ValidUntil(), observed, nil
}

func (port *BootstrapStorageLifecyclePort) ExecuteClaimedStep(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, error) {
	if port == nil || ctx == nil {
		return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("execution context")
	}
	intent, supported := port.supportedIntent(claim.Record.StepID)
	if !supported {
		return port.delegate.ExecuteClaimedStep(ctx, claim)
	}
	observation, err := port.claimObservation(claim)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, StorageTarget{
		Account: port.envelope.ApprovingHuman, Configuration: port.configuration,
	})
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	switch intent.Kind {
	case bootstrap.IntentAuditRetention:
		return port.executeK1b(ctx, claim, session, observation)
	case bootstrap.IntentBucketIAM, bootstrap.IntentControlPrefix:
		return port.executeBucketIAM(ctx, claim, session, observation)
	default:
		return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("intent kind")
	}
}

func (port *BootstrapStorageLifecyclePort) supportedIntent(stepID string) (bootstrap.StepIntent, bool) {
	intent, ok := port.intents[stepID]
	if !ok {
		return bootstrap.StepIntent{}, false
	}
	return intent, intent.Kind == bootstrap.IntentAuditRetention || intent.Kind == bootstrap.IntentBucketIAM ||
		intent.Kind == bootstrap.IntentControlPrefix
}

func (port *BootstrapStorageLifecyclePort) intentResources(
	intent bootstrap.StepIntent,
	expected []control.ExpectedObservationV2,
) ([]bootstrap.DesiredResource, error) {
	if len(expected) != len(intent.ResourceIDs) {
		return nil, bootstrapStorageLifecycleError("resource count")
	}
	resources := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
	for index, id := range intent.ResourceIDs {
		resource, ok := port.resources[id]
		if !ok || (resource.Kind != bootstrap.ResourceBucket && resource.Kind != bootstrap.ResourceControlObject) ||
			!lifecycleStaticObservationMatches(expected[index], resource) {
			return nil, bootstrapStorageLifecycleError("resource binding")
		}
		resources[index] = resource
	}
	return resources, nil
}

func (port *BootstrapStorageLifecyclePort) controlResourceObservation(
	ctx context.Context,
	base control.ExpectedObservationV2,
	desired bootstrap.DesiredResource,
) (control.ExpectedObservationV2, string, error) {
	name, err := control.LockObjectName(port.configuration.Environment())
	switch desired.ID {
	case "environment-lock":
	case "pending-harness":
		name, err = control.HarnessStateObjectName(), nil
	case "control-adoption":
		name, err = control.AdoptionObjectName(port.configuration.Environment())
	default:
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control resource kind")
	}
	if err != nil || desired.Name != name.String() {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control resource identity")
	}
	stored, err := port.controlStore.Read(ctx, name)
	if err != nil {
		if errors.Is(err, control.ErrObjectNotFound) {
			fingerprint, hashErr := iamHashCanonical(struct {
				Schema     string `json:"schema"`
				ResourceID string `json:"resourceId"`
				Class      string `json:"class"`
			}{Schema: "ctrldb.ctrlboard.dev/bootstrap-control-observation/v1", ResourceID: desired.ID, Class: control.ObservationAbsent})
			if hashErr != nil {
				return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control absence fingerprint")
			}
			base.ObservationClass, base.ObservationFingerprint = control.ObservationAbsent, fingerprint
			return base, "", nil
		}
		return control.ExpectedObservationV2{}, "", err
	}
	// The clean adoption path creates these objects once. Their presence is
	// evidence of prior or partial execution, never permission to overwrite.
	if desired.ID != "environment-lock" {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("adoption object already exists")
	}
	if !stored.Descriptor.MatchesContent(stored.Content) {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control descriptor")
	}
	lock, err := control.ParseLockRecordV2(stored.Content)
	if err != nil || !port.matchesHeldLock(lock) {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("held lock")
	}
	descriptor, err := iamHashCanonical(control.ProviderDescriptor(stored.Descriptor))
	if err != nil {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control provider descriptor")
	}
	fingerprint, err := iamHashCanonical(struct {
		Schema     string                             `json:"schema"`
		ResourceID string                             `json:"resourceId"`
		Class      string                             `json:"class"`
		RecordHash string                             `json:"recordHash"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
	}{
		Schema: "ctrldb.ctrlboard.dev/bootstrap-control-observation/v1", ResourceID: desired.ID,
		Class: control.ObservationPartial, RecordHash: lock.RecordSHA256, Descriptor: control.ProviderDescriptor(stored.Descriptor),
	})
	if err != nil {
		return control.ExpectedObservationV2{}, "", bootstrapStorageLifecycleError("control observation fingerprint")
	}
	base.ObservationClass, base.ObservationFingerprint = control.ObservationPartial, fingerprint
	return base, descriptor, nil
}

func (port *BootstrapStorageLifecyclePort) matchesHeldLock(lock control.LockRecordV2) bool {
	now := port.clock().UTC()
	return lock.State == control.LockStateHeld && lock.Project == port.envelope.Project &&
		lock.Environment == port.envelope.Environment && lock.WorkflowID == port.envelope.WorkflowID &&
		lock.OperationID == port.envelope.OperationID && lock.PlanID == port.envelope.PlanID &&
		lock.PlanV1Hash == port.envelope.PlanV1Hash && lock.PlanDocumentSHA256 == port.envelope.PlanDocumentSHA256 &&
		lock.ContractHash == port.envelope.ContractHash && lock.EnvelopeSHA256 == port.envelope.EnvelopeSHA256 &&
		lock.EnvelopeBindingSHA256 == port.envelope.EnvelopeBindingSHA256 && lock.LeaseUntil != nil &&
		lock.AuthorizationValidUntil != nil && now.Before(*lock.LeaseUntil) && now.Before(*lock.AuthorizationValidUntil)
}

func storageLifecycleResourceObservation(
	base control.ExpectedObservationV2,
	desired bootstrap.DesiredResource,
	preflight observation.HarnessPreflight,
) (control.ExpectedObservationV2, error) {
	matches := make([]observation.Resource, 0, 1)
	for _, candidate := range preflight.Resources() {
		if candidate.Kind == observation.ResourceBucket && candidate.Name == desired.Name {
			if candidate.Project != desired.Project || candidate.Location != desired.Location || candidate.ProviderID != desired.ProviderID {
				return control.ExpectedObservationV2{}, bootstrapStorageLifecycleError("provider identity")
			}
			matches = append(matches, candidate)
		}
	}
	if len(matches) > 1 {
		return control.ExpectedObservationV2{}, bootstrapStorageLifecycleError("duplicate provider identity")
	}
	class := control.ObservationAbsent
	if len(matches) == 1 {
		class = control.ObservationPartial
	}
	fingerprint, err := iamHashCanonical(struct {
		Schema     string                 `json:"schema"`
		Revision   string                 `json:"revision"`
		ResourceID string                 `json:"resourceId"`
		Class      string                 `json:"class"`
		Observed   []observation.Resource `json:"observed"`
	}{
		Schema: "ctrldb.ctrlboard.dev/bootstrap-storage-observation/v1", Revision: preflight.Revision(),
		ResourceID: desired.ID, Class: class, Observed: matches,
	})
	if err != nil {
		return control.ExpectedObservationV2{}, bootstrapStorageLifecycleError("observation fingerprint")
	}
	base.ObservationClass, base.ObservationFingerprint = class, fingerprint
	return base, nil
}

func (port *BootstrapStorageLifecyclePort) claimObservation(claim control.VerifiedPhaseClaim) (storageLifecycleObservation, error) {
	port.mutex.Lock()
	current, ok := port.observations[claim.Record.StepID]
	port.mutex.Unlock()
	if !ok || !current.preflight.FreshAt(port.clock().UTC()) ||
		claim.Record.ObservationRevision != current.preflight.Revision() ||
		!claim.Record.ObservedAt.Equal(current.preflight.ObservedAt()) ||
		!claim.Record.ObservationValidUntil.Equal(current.preflight.ValidUntil()) ||
		!slices.Equal(claim.Record.Resources, current.resources) {
		return storageLifecycleObservation{}, bootstrapStorageLifecycleError("claim observation")
	}
	return current, nil
}

func (port *BootstrapStorageLifecyclePort) executeK1b(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	session *StorageSession,
	observed storageLifecycleObservation,
) (control.ClaimedStepObservation, error) {
	identity := control.BucketIdentity{
		Name: port.configuration.AuditBucket(), Project: port.configuration.Project(), Location: port.configuration.Region(),
	}
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil || !exists || !auditFoundationBucket(state, identity) {
		return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("K1b audit baseline")
	}
	matched := false
	for _, resource := range observed.preflight.Resources() {
		if resource.Kind == observation.ResourceBucket && resource.Name == identity.Name && resource.Project == identity.Project && resource.Location == identity.Location &&
			resource.ImmutableID == strconv.FormatInt(state.Generation, 10) {
			matched = true
		}
	}
	if !matched {
		return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("K1b observed audit incarnation changed")
	}
	original := state
	if state.RetentionLocked {
		if state.RetentionSeconds != control.AuditRetentionSeconds {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("K1b locked retention")
		}
	} else {
		if state.RetentionSeconds == 0 {
			if err := session.configureRetention(ctx, identity, control.AuditRetentionSeconds, &original); err != nil {
				return control.ClaimedStepObservation{}, err
			}
			state, exists, err = session.DescribeBucket(ctx, identity.Name)
		}
		if err != nil || !exists || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) ||
			!auditFoundationBucket(state, identity) || state.RetentionSeconds != control.AuditRetentionSeconds || state.RetentionLocked {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("K1b retention configuration")
		}
		if err := session.lockRetention(ctx, identity, state.Metageneration, &original); err != nil {
			return control.ClaimedStepObservation{}, err
		}
		state, exists, err = session.DescribeBucket(ctx, identity.Name)
		if err != nil || !exists || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) ||
			!auditFoundationBucket(state, identity) || !state.RetentionLocked || state.RetentionSeconds != control.AuditRetentionSeconds {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("K1b retention lock")
		}
	}
	auditDescriptor, err := bucketStateDescriptor(state)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	resources, err := storageLifecycleResults(claim, observed, map[string]string{"audit-bucket": auditDescriptor})
	return control.ClaimedStepObservation{Resources: resources}, err
}

func (port *BootstrapStorageLifecyclePort) executeBucketIAM(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	session *StorageSession,
	observation storageLifecycleObservation,
) (control.ClaimedStepObservation, error) {
	desired := bootstrap.HarnessDesiredState{
		AuditBucket: port.configuration.AuditBucket(), ControlBucket: port.configuration.ControlBucket(),
		OperatorPrincipal: port.configuration.OperatorPrincipal(), DestructivePrincipal: port.configuration.DestructivePrincipal(),
		VMPrincipal: port.configuration.VMPrincipal(), WipePrincipal: port.configuration.WipeServiceAccount(),
	}
	policy, err := control.RenderBucketPolicy(claim.Record.StepID, desired)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	byBucket := map[string][]control.BucketBinding{}
	for _, binding := range policy.Bindings {
		byBucket[binding.Bucket] = append(byBucket[binding.Bucket], binding)
	}
	identities := map[string]control.BucketIdentity{
		port.configuration.AuditBucket(): {
			Name: port.configuration.AuditBucket(), Project: port.configuration.Project(), Location: port.configuration.Region(),
		},
		port.configuration.ControlBucket(): {
			Name: port.configuration.ControlBucket(), Project: port.configuration.Project(), Location: port.configuration.Region(),
		},
	}
	buckets := make([]string, 0, len(byBucket))
	for _, bucket := range []string{port.configuration.AuditBucket(), port.configuration.ControlBucket()} {
		if len(byBucket[bucket]) != 0 {
			buckets = append(buckets, bucket)
		}
	}
	if len(buckets) != len(byBucket) {
		return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("bucket IAM target")
	}
	for _, bucket := range buckets {
		wanted := byBucket[bucket]
		current, readErr := session.GetBindings(ctx, identities[bucket])
		if readErr != nil {
			return control.ClaimedStepObservation{}, readErr
		}
		if !port.admissibleBucketIAM(claim.Record.StepID, bucket, current, wanted) {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("bucket IAM baseline")
		}
		for _, binding := range wanted {
			if !slices.Contains(current, binding) {
				if err := session.AddBinding(ctx, identities[bucket], binding); err != nil {
					return control.ClaimedStepObservation{}, err
				}
			}
		}
		current, readErr = session.GetBindings(ctx, identities[bucket])
		if readErr != nil {
			return control.ClaimedStepObservation{}, readErr
		}
		if !port.admissibleBucketIAM(claim.Record.StepID, bucket, current, wanted) {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("bucket IAM verification")
		}
		for _, binding := range wanted {
			count := 0
			for _, actual := range current {
				if actual == binding {
					count++
				}
			}
			if count != 1 {
				return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("bucket IAM binding verification")
			}
		}
	}
	descriptors := make(map[string]string, len(buckets))
	for _, expected := range claim.Record.Resources {
		if expected.Kind != bootstrap.ResourceBucket {
			continue
		}
		bindings := append([]control.BucketBinding(nil), byBucket[expected.Name]...)
		descriptor, hashErr := iamHashCanonical(bindings)
		if hashErr != nil || len(bindings) == 0 {
			return control.ClaimedStepObservation{}, bootstrapStorageLifecycleError("bucket IAM result descriptor")
		}
		descriptors[expected.ResourceID] = descriptor
	}
	resources, err := storageLifecycleResults(claim, observation, descriptors)
	return control.ClaimedStepObservation{Resources: resources}, err
}

func (port *BootstrapStorageLifecyclePort) admissibleBucketIAM(
	stepID string,
	bucket string,
	current []control.BucketBinding,
	wanted []control.BucketBinding,
) bool {
	allowed := make(map[control.BucketBinding]struct{}, len(wanted)+3)
	for _, binding := range wanted {
		allowed[binding] = struct{}{}
	}
	if stepID == "t6-control-prefix" {
		prior, err := control.RenderBucketPolicy("k3-bucket-iam", bootstrap.HarnessDesiredState{
			AuditBucket: port.configuration.AuditBucket(), ControlBucket: port.configuration.ControlBucket(),
			OperatorPrincipal: port.configuration.OperatorPrincipal(), DestructivePrincipal: port.configuration.DestructivePrincipal(),
			VMPrincipal: port.configuration.VMPrincipal(), WipePrincipal: port.configuration.WipeServiceAccount(),
		})
		if err != nil {
			return false
		}
		for _, binding := range prior.Bindings {
			if binding.Bucket == bucket {
				allowed[binding] = struct{}{}
			}
		}
	}
	managed := map[string]struct{}{
		"serviceAccount:" + port.configuration.OperatorPrincipal():    {},
		"serviceAccount:" + port.configuration.DestructivePrincipal(): {},
		"serviceAccount:" + port.configuration.VMPrincipal():          {},
		"serviceAccount:" + port.configuration.WipeServiceAccount():   {},
	}
	for _, binding := range current {
		if _, isManaged := managed[binding.Member]; !isManaged {
			continue
		}
		if _, ok := allowed[binding]; !ok {
			return false
		}
	}
	return true
}

func storageLifecycleResults(
	claim control.VerifiedPhaseClaim,
	observation storageLifecycleObservation,
	descriptors map[string]string,
) ([]control.BootstrapResultResourceV1, error) {
	resources := make([]control.BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		descriptor := descriptors[expected.ResourceID]
		if descriptor == "" {
			descriptor = observation.descriptors[expected.ResourceID]
		}
		if !storageSHA256Pattern.MatchString(descriptor) {
			return nil, bootstrapStorageLifecycleError("result descriptor binding")
		}
		resources[index] = control.BootstrapResultResourceV1{
			ResourceID: expected.ResourceID, ProviderID: expected.ProviderID, Outcome: control.ResultDesired,
			ObservedStateFingerprint: expected.DesiredStateFingerprint, ProviderDescriptorSHA256: descriptor,
		}
	}
	return resources, nil
}

func bucketStateDescriptor(state control.BucketState) (string, error) {
	descriptor, err := iamHashCanonical(struct {
		Generation     int64     `json:"generation"`
		Metageneration int64     `json:"metageneration"`
		TimeCreated    time.Time `json:"timeCreated"`
	}{Generation: state.Generation, Metageneration: state.Metageneration, TimeCreated: state.TimeCreated})
	if err != nil {
		return "", bootstrapStorageLifecycleError("bucket descriptor")
	}
	return descriptor, nil
}

func (port *BootstrapStorageLifecyclePort) ExecuteT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	return port.delegate.ExecuteT8(ctx, claim)
}

func (port *BootstrapStorageLifecyclePort) Document(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2) error {
	return port.delegate.Document(ctx, envelope, lock)
}

func (port *BootstrapStorageLifecyclePort) ProviderQuiescent(ctx context.Context) (bool, error) {
	return port.delegate.ProviderQuiescent(ctx)
}

func (port *BootstrapStorageLifecyclePort) Finalize(
	ctx context.Context,
	envelope control.BootstrapEnvelopeV2,
	lock control.BootstrapLockHandleV2,
	release control.RecordRefV1,
) error {
	return port.delegate.Finalize(ctx, envelope, lock, release)
}

func bootstrapStorageLifecycleError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapStorageLifecycleRejected, source)
}
