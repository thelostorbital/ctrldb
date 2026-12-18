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
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrBootstrapBucketPortRejected = errors.New("gcp bootstrap bucket port rejected")

type BootstrapBucketPortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	Storage       *StorageClient
	Clock         func() time.Time
}

// BootstrapBucketPort provides the coordinator's initial bucket observations
// and the sole pre-claim mutation: creating the exact sealed audit bucket.
// It caches one exhaustive read so audit and control absence share a revision.
type BootstrapBucketPort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	read          *ReadClient
	storage       *StorageClient
	clock         func() time.Time
	plan          bootstrap.CompiledPlan
	intent        bootstrap.StepIntent
	resource      bootstrap.DesiredResource
	mutex         sync.Mutex
	preflight     observation.HarnessPreflight
	auditObserved bool
	controlSeen   bool
}

var (
	_ control.BootstrapAuditCreator    = (*BootstrapBucketPort)(nil)
	_ control.BootstrapControlObserver = (*BootstrapBucketPort)(nil)
)

func NewBootstrapBucketPort(options BootstrapBucketPortOptions) (*BootstrapBucketPort, error) {
	if options.Read == nil || options.Storage == nil || options.Clock == nil {
		return nil, bootstrapBucketPortError("options")
	}
	envelope, _, err := control.VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil {
		return nil, bootstrapBucketPortError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, bootstrapBucketPortError("configuration")
	}
	var intent bootstrap.StepIntent
	for _, candidate := range plan.Intents() {
		if candidate.StepID == "k1a-audit-handoff" {
			intent = candidate
			break
		}
	}
	if intent.StepID == "" || intent.Kind != bootstrap.IntentAuditBootstrap || len(intent.ResourceIDs) != 1 {
		return nil, bootstrapBucketPortError("K1a intent")
	}
	var resource bootstrap.DesiredResource
	for _, candidate := range plan.DesiredResources() {
		if candidate.ID == intent.ResourceIDs[0] {
			resource = candidate
			break
		}
	}
	if resource.ID != "audit-bucket" || resource.Kind != bootstrap.ResourceBucket {
		return nil, bootstrapBucketPortError("K1a resource")
	}
	return &BootstrapBucketPort{
		envelope: options.Envelope, configuration: options.Configuration, read: options.Read,
		storage: options.Storage, clock: options.Clock, plan: plan, intent: intent, resource: resource,
	}, nil
}

func (port *BootstrapBucketPort) ObserveExactAuditBucket(ctx context.Context) (control.BucketObservation, error) {
	return port.observeBucket(ctx, true)
}

func (port *BootstrapBucketPort) ObserveExactControlBucket(ctx context.Context) (control.BucketObservation, error) {
	return port.observeBucket(ctx, false)
}

func (port *BootstrapBucketPort) observeBucket(ctx context.Context, audit bool) (control.BucketObservation, error) {
	if port == nil || ctx == nil {
		return control.BucketObservation{}, bootstrapBucketPortError("observation context")
	}
	port.mutex.Lock()
	preflight := port.preflight
	if !preflight.FreshAt(port.clock().UTC()) {
		var err error
		preflight, err = port.read.ObserveHarness(ctx, HarnessReadRequest{
			Account: port.envelope.ApprovingHuman, Configuration: port.configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
		})
		if err != nil {
			port.mutex.Unlock()
			return control.BucketObservation{}, err
		}
		port.preflight = preflight
		port.auditObserved, port.controlSeen = false, false
	}
	name := port.configuration.ControlBucket()
	if audit {
		name = port.configuration.AuditBucket()
		port.auditObserved = true
	} else {
		port.controlSeen = true
	}
	port.mutex.Unlock()
	return bucketObservationFromPreflight(preflight, port.configuration, name)
}

func (port *BootstrapBucketPort) CreateExactAuditBucket(ctx context.Context) (control.BucketDescriptor, error) {
	if port == nil || ctx == nil {
		return control.BucketDescriptor{}, bootstrapBucketPortError("create context")
	}
	port.mutex.Lock()
	preflight := port.preflight
	ready := port.auditObserved && port.controlSeen && preflight.FreshAt(port.clock().UTC())
	port.mutex.Unlock()
	if !ready {
		return control.BucketDescriptor{}, bootstrapBucketPortError("fresh paired observations")
	}
	for _, resource := range preflight.Resources() {
		if resource.Kind == observation.ResourceBucket &&
			(resource.Name == port.configuration.AuditBucket() || resource.Name == port.configuration.ControlBucket()) {
			return control.BucketDescriptor{}, bootstrapBucketPortError("bucket is no longer absent")
		}
	}
	deadline := earliestVerifiedClaimDeadline(
		preflight.ValidUntil(), port.envelope.Approval.ValidUntil, port.plan.Plan().ExpiresAt,
		port.plan.Binding().ValidUntil, port.plan.PermissionEvidence().ValidUntil,
	)
	authorization := StorageMutationAuthorization{
		PlanDocumentSHA256: port.envelope.PlanDocumentSHA256, PlanV1Hash: port.envelope.PlanV1Hash,
		EnvelopeBindingSHA256: port.envelope.EnvelopeBindingSHA256, OperationID: port.envelope.OperationID,
		StepID: port.intent.StepID, Attempt: 1, ExecutingIdentity: port.intent.ExecutingIdentity,
		ObservationRevision: preflight.Revision(), ObservedAt: preflight.ObservedAt(), ValidUntil: preflight.ValidUntil(),
		AuthorizationValidUntil: deadline, Now: port.clock().UTC(),
	}
	session, err := port.storage.authorizePreclaimAuditBootstrap(
		authorization, port.intent, []bootstrap.DesiredResource{port.resource},
		StorageTarget{Account: port.envelope.ApprovingHuman, Configuration: port.configuration},
	)
	if err != nil {
		return control.BucketDescriptor{}, err
	}
	identity := control.BucketIdentity{
		Name: port.configuration.AuditBucket(), Project: port.configuration.Project(), Location: port.configuration.Region(),
	}
	original, err := session.createAuditBucket(ctx, identity)
	if err != nil {
		return control.BucketDescriptor{}, err
	}
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil || !exists || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) || !admissibleAuditBootstrapBucket(state, identity) {
		return control.BucketDescriptor{}, bootstrapBucketPortError("created audit verification")
	}
	return control.BucketDescriptor{
		Identity: identity, Generation: original.Generation, Metageneration: state.Metageneration,
		TimeCreated: state.TimeCreated, Fingerprint: port.resource.DesiredStateFingerprint,
	}, nil
}

func bucketObservationFromPreflight(
	preflight observation.HarnessPreflight,
	configuration config.HarnessConfiguration,
	name string,
) (control.BucketObservation, error) {
	identity := control.BucketIdentity{Name: name, Project: configuration.Project(), Location: configuration.Region()}
	matches := make([]observation.Resource, 0, 1)
	for _, resource := range preflight.Resources() {
		if resource.Kind == observation.ResourceBucket && resource.Name == name {
			if resource.Project != identity.Project || resource.Location != identity.Location {
				return control.BucketObservation{}, bootstrapBucketPortError("bucket identity")
			}
			matches = append(matches, resource)
		}
	}
	if len(matches) > 1 {
		return control.BucketObservation{}, bootstrapBucketPortError("duplicate bucket identity")
	}
	fingerprint, err := iamHashCanonical(struct {
		Schema   string                 `json:"schema"`
		Revision string                 `json:"revision"`
		Identity control.BucketIdentity `json:"identity"`
		Observed []observation.Resource `json:"observed"`
	}{
		Schema: "ctrldb.ctrlboard.dev/bootstrap-bucket-observation/v1", Revision: preflight.Revision(),
		Identity: identity, Observed: matches,
	})
	if err != nil {
		return control.BucketObservation{}, bootstrapBucketPortError("observation fingerprint")
	}
	return control.BucketObservation{
		Exists: len(matches) == 1, Identity: identity, Fingerprint: fingerprint,
		ObservedAt: preflight.ObservedAt(), ValidUntil: preflight.ValidUntil(), Revision: preflight.Revision(),
	}, nil
}

func bootstrapBucketPortError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapBucketPortRejected, source)
}
