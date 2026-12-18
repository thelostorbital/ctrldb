// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const networkT8StateSchemaV1 = "ctrldb.ctrlboard.dev/t8-network-state/v1"

// networkT8Evidence is a provider-derived, read-only snapshot of all six
// permanent harness network resources. It remains package-private so only the
// composed live T8 verifier can turn it into admission evidence.
type networkT8Evidence struct {
	stateRevision string
	observedAt    time.Time
	validUntil    time.Time
	resources     []networkT8ResourceObservation
}

type networkT8StatePayload struct {
	Schema    string                         `json:"schema"`
	Resources []networkT8ResourceObservation `json:"resources"`
}

type networkT8ResourceObservation struct {
	ResourceID              string                 `json:"resourceId"`
	Kind                    bootstrap.ResourceKind `json:"kind"`
	Name                    string                 `json:"name"`
	Project                 string                 `json:"project"`
	Location                string                 `json:"location"`
	ProviderID              string                 `json:"providerId"`
	DesiredStateFingerprint string                 `json:"desiredStateFingerprint"`
	IncarnationID           string                 `json:"incarnationId,omitempty"`
	ParentIncarnationID     string                 `json:"parentIncarnationId,omitempty"`
}

// verifyNetworkForT8 derives the expected T1-T4 resources from the plan in the
// sealed envelope and observes each one through the strict network parsers. It
// has no create, update, or delete path.
func (client *NetworkClient) verifyNetworkForT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	target NetworkTarget,
) (networkT8Evidence, error) {
	if client == nil || client.googleIdentity == nil || ctx == nil {
		return networkT8Evidence{}, networkError(NetworkFailureInvalid, "T8 client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, target.Account)
	if err != nil || execution.intent.Kind != bootstrap.IntentIsolationGate || execution.intent.StepID != "t8-isolation-gate" {
		return networkT8Evidence{}, networkError(NetworkFailureAuthorization, "T8 verified claim")
	}
	if !bootstrap.HarnessDesiredStateMatches(execution.desired, target.Configuration, target.Account) {
		return networkT8Evidence{}, networkError(NetworkFailureTarget, "T8 target")
	}
	now := client.clock().UTC()
	if err := validateNetworkT8Context(claim, execution.validUntil, target, now); err != nil {
		return networkT8Evidence{}, err
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return networkT8Evidence{}, networkError(NetworkFailureAuthorization, "T8 plan")
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(execution.intent.TimeoutSeconds)*time.Second)
	defer cancel()
	byID := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		byID[resource.ID] = resource
	}
	state := networkT8StatePayload{Schema: networkT8StateSchemaV1, Resources: []networkT8ResourceObservation{}}
	parentIDs := make(map[string]string)
	for _, intent := range plan.Intents() {
		if _, supported := networkIntentSteps[intent.Kind]; !supported {
			continue
		}
		resources := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
		for index, id := range intent.ResourceIDs {
			resource, ok := byID[id]
			if !ok {
				return networkT8Evidence{}, networkError(NetworkFailureTarget, "T8 resource")
			}
			resources[index] = resource
		}
		if err := validateNetworkIntent(intent); err != nil {
			return networkT8Evidence{}, err
		}
		expected, err := expectedNetworkResources(intent, resources, target)
		if err != nil {
			return networkT8Evidence{}, err
		}
		for _, resource := range expected {
			if resource.resource.Kind == bootstrap.ResourceNAT {
				resource.parentIncarnationID = parentIDs[resource.resource.ParentProviderID]
			}
			observed, err := client.observe(stepContext, resource, true)
			if err != nil {
				return networkT8Evidence{}, err
			}
			if !observed.present || (observed.incarnationID == "" && observed.parentIncarnationID == "") {
				return networkT8Evidence{}, networkError(NetworkFailureDrift, resource.resource.ID+" is absent")
			}
			state.Resources = append(state.Resources, networkT8ResourceObservation{
				ResourceID: resource.resource.ID, Kind: resource.resource.Kind, Name: resource.resource.Name,
				Project: resource.resource.Project, Location: resource.resource.Location,
				ProviderID:              resource.resource.ProviderID,
				DesiredStateFingerprint: resource.resource.DesiredStateFingerprint, IncarnationID: observed.incarnationID, ParentIncarnationID: observed.parentIncarnationID,
			})
			if resource.resource.Kind == bootstrap.ResourceRouter {
				parentIDs[resource.resource.ProviderID] = observed.incarnationID
			}
		}
	}
	if len(state.Resources) != 6 {
		return networkT8Evidence{}, networkError(NetworkFailureTarget, "T8 network closure")
	}
	verifiedAt := client.clock().UTC()
	validUntil := earliestVerifiedClaimDeadline(target.Preflight.ValidUntil(), execution.validUntil)
	if !utcInstant(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(validUntil) || !target.Preflight.FreshAt(verifiedAt) {
		return networkT8Evidence{}, networkError(NetworkFailureAuthorization, "T8 completion freshness")
	}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return networkT8Evidence{}, networkError(NetworkFailureUnverified, "T8 state revision")
	}
	return networkT8Evidence{
		stateRevision: revision, observedAt: now, validUntil: validUntil,
		resources: append([]networkT8ResourceObservation(nil), state.Resources...),
	}, nil
}

func validateNetworkT8Context(
	claim control.VerifiedPhaseClaim,
	claimDeadline time.Time,
	target NetworkTarget,
	now time.Time,
) error {
	if err := validateNetworkTarget(target); err != nil {
		return err
	}
	preflight := target.Preflight
	if preflight.Revision() != claim.Record.ObservationRevision ||
		!preflight.ObservedAt().Equal(claim.Record.ObservedAt) ||
		!preflight.ValidUntil().Equal(claim.Record.ObservationValidUntil) ||
		!utcInstant(now) || now.Before(claim.Record.ObservedAt) ||
		!now.Before(claimDeadline) || !preflight.FreshAt(now) {
		return networkError(NetworkFailureAuthorization, "T8 preflight")
	}
	return nil
}
