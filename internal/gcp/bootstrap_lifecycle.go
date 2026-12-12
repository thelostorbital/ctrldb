// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var (
	ErrBootstrapLifecycleRejected    = errors.New("gcp bootstrap lifecycle rejected")
	ErrBootstrapLifecycleUnsupported = errors.New("gcp bootstrap lifecycle step unsupported")
)

type BootstrapLifecyclePortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	Network       *NetworkClient
	IAM           *IAMClient
	Delegate      control.BootstrapLifecycleMutationPort
	Clock         func() time.Time
}

type lifecycleObservation struct {
	preflight observation.HarnessPreflight
	resources []control.ExpectedObservationV2
}

// BootstrapLifecyclePort wires the sealed GCP readers and T1-T5 mutation
// adapters into the coordinator contract. Steps outside T1-T5 remain owned
// by the supplied foundation/terminal delegate.
type BootstrapLifecyclePort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	read          *ReadClient
	network       *NetworkClient
	iam           *IAMClient
	delegate      control.BootstrapLifecycleMutationPort
	clock         func() time.Time
	intents       map[string]bootstrap.StepIntent
	resources     map[string]bootstrap.DesiredResource
	mutex         sync.Mutex
	observations  map[string]lifecycleObservation
}

var _ control.BootstrapLifecycleMutationPort = (*BootstrapLifecyclePort)(nil)

func NewBootstrapLifecyclePort(options BootstrapLifecyclePortOptions) (*BootstrapLifecyclePort, error) {
	if options.Read == nil || options.Network == nil || options.IAM == nil ||
		options.Delegate == nil || options.Clock == nil {
		return nil, lifecycleError("options")
	}
	// Verify the supplied seal rather than silently resealing caller edits.
	// Parsing also detaches every mutable field retained by this adapter.
	encoded, err := json.Marshal(options.Envelope)
	if err != nil {
		return nil, lifecycleError("envelope encoding")
	}
	envelope, err := control.ParseBootstrapEnvelopeV2(encoded)
	if err != nil {
		return nil, lifecycleError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, lifecycleError("configuration")
	}
	intents := make(map[string]bootstrap.StepIntent, len(plan.Intents()))
	for _, intent := range plan.Intents() {
		intents[intent.StepID] = intent
	}
	resources := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		resources[resource.ID] = resource
	}
	return &BootstrapLifecyclePort{
		envelope: options.Envelope, configuration: options.Configuration,
		read: options.Read, network: options.Network, iam: options.IAM, delegate: options.Delegate, clock: options.Clock,
		intents: intents, resources: resources, observations: make(map[string]lifecycleObservation),
	}, nil
}

func lifecycleConfigurationMatches(desired bootstrap.HarnessDesiredState, actual config.HarnessConfiguration, account string) bool {
	return bootstrap.HarnessDesiredStateMatches(desired, actual, account)
}

func (port *BootstrapLifecyclePort) ObserveIntent(
	ctx context.Context,
	stepID string,
	expected []control.ExpectedObservationV2,
) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	if port == nil || ctx == nil {
		return "", time.Time{}, time.Time{}, nil, lifecycleError("observation context")
	}
	intent, supported := port.supportedIntent(stepID)
	if !supported {
		return port.delegate.ObserveIntent(ctx, stepID, expected)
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
	for index := range expected {
		observed[index], err = lifecycleResourceObservation(expected[index], desired[index], preflight)
		if err != nil {
			return "", time.Time{}, time.Time{}, nil, err
		}
	}
	port.mutex.Lock()
	port.observations[stepID] = lifecycleObservation{preflight: preflight, resources: append([]control.ExpectedObservationV2(nil), observed...)}
	port.mutex.Unlock()
	return preflight.Revision(), preflight.ObservedAt(), preflight.ValidUntil(), observed, nil
}

func (port *BootstrapLifecyclePort) ExecuteClaimedStep(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, error) {
	if port == nil || ctx == nil {
		return control.ClaimedStepObservation{}, lifecycleError("execution context")
	}
	intent, supported := port.supportedIntent(claim.Record.StepID)
	if !supported {
		return port.delegate.ExecuteClaimedStep(ctx, claim)
	}
	observation, err := port.claimObservation(claim)
	if err != nil {
		return control.ClaimedStepObservation{}, err
	}
	switch intent.Kind {
	case bootstrap.IntentNetwork, bootstrap.IntentSubnet, bootstrap.IntentNAT, bootstrap.IntentFirewall:
		result, applyErr := port.network.ApplyVerifiedClaim(ctx, claim, port.envelope, NetworkTarget{
			Account: port.envelope.ApprovingHuman, Configuration: port.configuration, Preflight: observation.preflight,
		})
		if applyErr != nil {
			return control.ClaimedStepObservation{Resources: lifecycleFailedNetworkResults(claim, result)}, applyErr
		}
		resources, convertErr := lifecycleNetworkResults(claim, result)
		return control.ClaimedStepObservation{Resources: resources}, convertErr
	case bootstrap.IntentIdentities:
		record, applyErr := port.iam.ApplyVerifiedClaim(ctx, claim, port.envelope, IAMTarget{
			Account: port.envelope.ApprovingHuman, Configuration: port.configuration,
		})
		if applyErr != nil {
			resources, evidenceErr := lifecycleFailedIAMResults(claim, record)
			return control.ClaimedStepObservation{Resources: resources}, errors.Join(applyErr, evidenceErr)
		}
		resources, convertErr := lifecycleIAMResults(claim, record)
		return control.ClaimedStepObservation{Resources: resources}, convertErr
	default:
		return control.ClaimedStepObservation{}, lifecycleUnsupported(intent.StepID)
	}
}

func (port *BootstrapLifecyclePort) supportedIntent(stepID string) (bootstrap.StepIntent, bool) {
	intent, ok := port.intents[stepID]
	if !ok {
		return bootstrap.StepIntent{}, false
	}
	switch intent.Kind {
	case bootstrap.IntentNetwork, bootstrap.IntentSubnet, bootstrap.IntentNAT, bootstrap.IntentFirewall, bootstrap.IntentIdentities:
		return intent, true
	default:
		return intent, false
	}
}

func (port *BootstrapLifecyclePort) intentResources(
	intent bootstrap.StepIntent,
	expected []control.ExpectedObservationV2,
) ([]bootstrap.DesiredResource, error) {
	if len(expected) != len(intent.ResourceIDs) {
		return nil, lifecycleError("observation resource count")
	}
	result := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
	for index, id := range intent.ResourceIDs {
		resource, ok := port.resources[id]
		if !ok || !lifecycleStaticObservationMatches(expected[index], resource) {
			return nil, lifecycleError("observation resource binding")
		}
		result[index] = resource
	}
	return result, nil
}

func lifecycleStaticObservationMatches(observed control.ExpectedObservationV2, desired bootstrap.DesiredResource) bool {
	return observed.ResourceID == desired.ID && observed.Kind == desired.Kind && observed.Name == desired.Name &&
		observed.Project == desired.Project && observed.Location == desired.Location &&
		observed.ProviderID == desired.ProviderID && observed.ParentProviderID == desired.ParentProviderID &&
		observed.Permanence == desired.Permanence && observed.DesiredStateFingerprint == desired.DesiredStateFingerprint
}

func lifecycleResourceObservation(
	base control.ExpectedObservationV2,
	desired bootstrap.DesiredResource,
	preflight observation.HarnessPreflight,
) (control.ExpectedObservationV2, error) {
	kind, ok := lifecycleObservationKind(desired.Kind)
	if !ok {
		return control.ExpectedObservationV2{}, lifecycleError("observation kind")
	}
	var matches []observation.Resource
	for _, candidate := range preflight.Resources() {
		if candidate.Kind == kind && candidate.Name == desired.Name {
			matches = append(matches, candidate)
		}
	}
	class := control.ObservationAbsent
	if len(matches) > 1 {
		return control.ExpectedObservationV2{}, lifecycleError("duplicate provider identity")
	}
	if len(matches) == 1 {
		candidate := matches[0]
		if candidate.Project != desired.Project || candidate.Location != desired.Location ||
			!lifecycleProviderIdentityMatches(candidate.ProviderID, desired) {
			return control.ExpectedObservationV2{}, lifecycleError("cross-boundary provider identity")
		}
		class = control.ObservationPartial
	}
	fingerprint, err := iamHashCanonical(struct {
		Schema     string                 `json:"schema"`
		Revision   string                 `json:"revision"`
		ResourceID string                 `json:"resourceId"`
		Class      string                 `json:"class"`
		Observed   []observation.Resource `json:"observed"`
	}{
		Schema: "ctrldb.ctrlboard.dev/bootstrap-live-observation/v1", Revision: preflight.Revision(),
		ResourceID: desired.ID, Class: class, Observed: matches,
	})
	if err != nil {
		return control.ExpectedObservationV2{}, lifecycleError("observation fingerprint")
	}
	base.ObservationClass, base.ObservationFingerprint = class, fingerprint
	return base, nil
}

func lifecycleProviderIdentityMatches(providerID string, desired bootstrap.DesiredResource) bool {
	switch desired.Kind {
	case bootstrap.ResourceNetwork, bootstrap.ResourceSubnetwork, bootstrap.ResourceRouter,
		bootstrap.ResourceNAT, bootstrap.ResourceFirewall:
		return computeSelfLinkMatches(providerID, desired.ProviderID)
	default:
		return providerID == desired.ProviderID
	}
}

func lifecycleObservationKind(kind bootstrap.ResourceKind) (observation.ResourceKind, bool) {
	switch kind {
	case bootstrap.ResourceNetwork:
		return observation.ResourceNetwork, true
	case bootstrap.ResourceSubnetwork:
		return observation.ResourceSubnetwork, true
	case bootstrap.ResourceRouter:
		return observation.ResourceRouter, true
	case bootstrap.ResourceNAT:
		return observation.ResourceNAT, true
	case bootstrap.ResourceFirewall:
		return observation.ResourceFirewall, true
	case bootstrap.ResourceServiceAccount:
		return observation.ResourceServiceAccount, true
	case bootstrap.ResourceCustomRole:
		return observation.ResourceCustomRole, true
	default:
		return "", false
	}
}

func (port *BootstrapLifecyclePort) claimObservation(claim control.VerifiedPhaseClaim) (lifecycleObservation, error) {
	port.mutex.Lock()
	current, ok := port.observations[claim.Record.StepID]
	port.mutex.Unlock()
	now := port.clock().UTC()
	if !ok || !current.preflight.FreshAt(now) ||
		claim.Record.ObservationRevision != current.preflight.Revision() ||
		!claim.Record.ObservedAt.Equal(current.preflight.ObservedAt()) ||
		!claim.Record.ObservationValidUntil.Equal(current.preflight.ValidUntil()) ||
		len(claim.Record.Resources) != len(current.resources) {
		return lifecycleObservation{}, lifecycleError("claim observation")
	}
	for index := range current.resources {
		if claim.Record.Resources[index] != current.resources[index] {
			return lifecycleObservation{}, lifecycleError("claim observation resources")
		}
	}
	return current, nil
}

func lifecycleNetworkResults(claim control.VerifiedPhaseClaim, result NetworkStepResult) ([]control.BootstrapResultResourceV1, error) {
	if len(result.Resources) != len(claim.Record.Resources) {
		return nil, lifecycleError("network result count")
	}
	resources := make([]control.BootstrapResultResourceV1, len(result.Resources))
	for index, actual := range result.Resources {
		expected := claim.Record.Resources[index]
		if actual.ResourceID != expected.ResourceID || actual.ProviderID != expected.ProviderID ||
			actual.DesiredStateFingerprint != expected.DesiredStateFingerprint || actual.IncarnationID == "" {
			return nil, lifecycleError("network result binding")
		}
		descriptor, err := iamHashCanonical(struct {
			ProviderID    string `json:"providerId"`
			IncarnationID string `json:"incarnationId"`
		}{ProviderID: actual.ProviderID, IncarnationID: actual.IncarnationID})
		if err != nil {
			return nil, lifecycleError("network result descriptor")
		}
		outcome := control.ResultDesired
		if actual.Outcome == NetworkResourceCreated {
			if claim.Record.Phase == bootstrap.IntentNetwork && (actual.CreationEvidence == nil ||
				actual.CreationEvidence.IncarnationID != actual.IncarnationID || len(actual.CreationEvidence.Routes) != 1) {
				return nil, lifecycleError("network creation evidence missing")
			}
			outcome = control.ResultCreated
		} else if actual.Outcome != NetworkResourceAlreadyPresent {
			return nil, lifecycleError("network result outcome")
		}
		resources[index] = control.BootstrapResultResourceV1{
			ResourceID: actual.ResourceID, ProviderID: actual.ProviderID, Outcome: outcome,
			ObservedStateFingerprint: actual.DesiredStateFingerprint, ProviderDescriptorSHA256: descriptor,
			NetworkCreation: lifecycleNetworkCreation(actual.CreationEvidence),
		}
	}
	return resources, nil
}

func lifecycleIAMResults(claim control.VerifiedPhaseClaim, record IAMIdentitiesRecord) ([]control.BootstrapResultResourceV1, error) {
	accounts := make(map[string]IAMServiceAccountObservation, len(record.ServiceAccounts))
	for _, account := range record.ServiceAccounts {
		accounts[account.Email] = account
	}
	roles := make(map[string]IAMRoleObservation, len(record.Roles))
	for _, role := range record.Roles {
		roles[role.Name] = role
	}
	createdAccounts := make(map[string]struct{}, len(record.CreatedServiceAccounts))
	for _, email := range record.CreatedServiceAccounts {
		createdAccounts[email] = struct{}{}
	}
	createdRoles := make(map[string]struct{}, len(record.CreatedRoles))
	for _, id := range record.CreatedRoles {
		createdRoles[id] = struct{}{}
	}
	resources := make([]control.BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		outcome := control.ResultDesired
		var descriptor any
		switch expected.Kind {
		case bootstrap.ResourceServiceAccount:
			account, ok := accounts[expected.Name]
			if !ok {
				return nil, lifecycleError("IAM account result")
			}
			descriptor = account
			if _, created := createdAccounts[expected.Name]; created {
				outcome = control.ResultCreated
			}
		case bootstrap.ResourceCustomRole:
			name := IAMCustomRoleName(expected.Project, expected.Name)
			role, ok := roles[name]
			if !ok {
				return nil, lifecycleError("IAM role result")
			}
			descriptor = role
			if _, created := createdRoles[expected.Name]; created {
				outcome = control.ResultCreated
			}
		default:
			return nil, lifecycleError("IAM result kind")
		}
		hash, err := iamHashCanonical(descriptor)
		if err != nil {
			return nil, lifecycleError("IAM result descriptor")
		}
		resources[index] = control.BootstrapResultResourceV1{
			ResourceID: expected.ResourceID, ProviderID: expected.ProviderID, Outcome: outcome,
			ObservedStateFingerprint: expected.DesiredStateFingerprint, ProviderDescriptorSHA256: hash,
		}
	}
	evidence, err := lifecycleFailedIAMResults(claim, record)
	if err != nil {
		return nil, err
	}
	if len(evidence) != len(resources) {
		return nil, lifecycleError("missing IAM result evidence")
	}
	for index := range resources {
		resources[index].ServiceAccountCreation = evidence[index].ServiceAccountCreation
	}
	return resources, nil
}

func (port *BootstrapLifecyclePort) ExecuteT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	return port.delegate.ExecuteT8(ctx, claim)
}

func (port *BootstrapLifecyclePort) Document(ctx context.Context, envelope control.BootstrapEnvelopeV2, lock control.BootstrapLockHandleV2) error {
	return port.delegate.Document(ctx, envelope, lock)
}

func (port *BootstrapLifecyclePort) ProviderQuiescent(ctx context.Context) (bool, error) {
	return port.delegate.ProviderQuiescent(ctx)
}

func (port *BootstrapLifecyclePort) Finalize(
	ctx context.Context,
	envelope control.BootstrapEnvelopeV2,
	lock control.BootstrapLockHandleV2,
	release control.RecordRefV1,
) error {
	return port.delegate.Finalize(ctx, envelope, lock, release)
}

func lifecycleError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapLifecycleRejected, source)
}

func lifecycleUnsupported(stepID string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapLifecycleUnsupported, stepID)
}

// Copy the evidence into the durable result so caller-owned slices cannot
// change the recorded route identities after conversion.
func lifecycleNetworkCreation(proof *NetworkCreationEvidence) *control.BootstrapNetworkCreationV1 {
	if proof == nil {
		return nil
	}
	result := &control.BootstrapNetworkCreationV1{
		IncarnationID: proof.IncarnationID, CreationTime: proof.CreationTime,
		OperationID: proof.OperationID, OperationName: proof.OperationName,
		InsertTime: proof.InsertTime, EndTime: proof.EndTime,
		Routes: make([]control.BootstrapNetworkRouteV1, len(proof.Routes)),
	}
	for index, route := range proof.Routes {
		result.Routes[index] = control.BootstrapNetworkRouteV1{IncarnationID: route.IncarnationID,
			Name: route.Name, ProviderID: route.ProviderID, CreationTime: route.CreationTime}
	}
	return result
}

// A failed verification never becomes a successful resource outcome. Preserve
// independently proven creation identities even when later reads fail or see a
// replacement; the coordinator records them with recovery-required status.
func lifecycleFailedNetworkResults(claim control.VerifiedPhaseClaim, result NetworkStepResult) []control.BootstrapResultResourceV1 {
	resources := make([]control.BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		resources[index] = control.BootstrapResultResourceV1{ResourceID: expected.ResourceID,
			ProviderID: expected.ProviderID, ObservedStateFingerprint: expected.DesiredStateFingerprint, Outcome: control.ResultUnknown}
		for _, created := range result.Created {
			if created.ResourceID == expected.ResourceID && created.ProviderID == expected.ProviderID &&
				created.OperationID == claim.Record.OperationID && created.StepID == claim.Record.StepID && created.Attempt == claim.Record.Attempt &&
				created.CreationEvidence != nil && created.IncarnationID == created.CreationEvidence.IncarnationID {
				resources[index].NetworkCreation = lifecycleNetworkCreation(created.CreationEvidence)
			}
		}
	}
	return resources
}
