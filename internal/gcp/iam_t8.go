// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const iamT8StateSchemaV1 = "ctrldb.ctrlboard.dev/t8-iam-state/v1"

// iamT8IdentityEvidence is the complete read-only identity result consumed by
// the live T8 lifecycle. It stays package-private so no external caller can
// construct or weaken a successful provider proof.
type iamT8IdentityEvidence struct {
	stateRevision string
	observedAt    time.Time
	validUntil    time.Time
	accounts      []IAMServiceAccountObservation
	roles         []IAMRoleObservation
	permissions   IAMPermissionMatrix
}

type iamT8PolicyObservation struct {
	Target   IAMBindingTarget           `json:"target"`
	Resource string                     `json:"resource"`
	Location string                     `json:"location,omitempty"`
	Etag     string                     `json:"etag"`
	Version  int64                      `json:"version"`
	Bindings []iamPolicyBindingDocument `json:"bindings"`
}

type iamT8StatePayload struct {
	Schema          string                         `json:"schema"`
	CatalogVersion  string                         `json:"catalogVersion"`
	ServiceAccounts []IAMServiceAccountObservation `json:"serviceAccounts"`
	Roles           []IAMRoleObservation           `json:"roles"`
	Policies        []iamT8PolicyObservation       `json:"policies"`
}

// verifyIdentitiesForT8 derives every expected value from the provider-
// verified T8 claim and its sealed envelope. It performs only read operations.
func (client *IAMClient) verifyIdentitiesForT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	target IAMTarget,
	preflight observation.HarnessPreflight,
) (iamT8IdentityEvidence, error) {
	if client == nil || ctx == nil {
		return iamT8IdentityEvidence{}, iamError(IAMFailureInvalid, "T8 client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, target.Account)
	if err != nil || execution.intent.Kind != bootstrap.IntentIsolationGate || execution.intent.StepID != "t8-isolation-gate" {
		return iamT8IdentityEvidence{}, iamError(IAMFailureAuthorization, "T8 verified claim")
	}
	if !bootstrap.HarnessDesiredStateMatches(execution.desired, target.Configuration, target.Account) {
		return iamT8IdentityEvidence{}, iamError(IAMFailureInvalid, "T8 target")
	}
	now := client.clock().UTC()
	if !iamValidUTC(now) || now.Before(claim.Record.ObservedAt) || !now.Before(execution.validUntil) ||
		preflight.Account() != target.Account || preflight.Project() != target.Configuration.Project() ||
		preflight.Region() != target.Configuration.Region() || preflight.Zone() != target.Configuration.Zone() ||
		preflight.Revision() != claim.Record.ObservationRevision ||
		!preflight.ObservedAt().Equal(claim.Record.ObservedAt) || !preflight.ValidUntil().Equal(claim.Record.ObservationValidUntil) ||
		!preflight.Exhaustive() || !preflight.FreshAt(now) || preflight.APIState(IAMTroubleshooterAPI) != observation.APIEnabled {
		return iamT8IdentityEvidence{}, iamError(IAMFailureAuthorization, "T8 preflight")
	}
	desired, err := iamDesiredIdentitiesFromPlan(target.Configuration, target.Account, execution.desired.IAMIdentities)
	if err != nil {
		return iamT8IdentityEvidence{}, err
	}
	state, err := client.observeT8IdentityState(ctx, desired)
	if err != nil {
		return iamT8IdentityEvidence{}, err
	}
	authorization := IAMMutationAuthorization{
		PlanDocumentSHA256: claim.Record.PlanDocumentSHA256, PlanV1Hash: claim.Record.PlanV1Hash,
		EnvelopeBindingSHA256: claim.Record.EnvelopeBindingSHA256, OperationID: claim.Record.OperationID,
		StepID: claim.Record.StepID, Attempt: claim.Record.Attempt,
		ClaimGeneration: claim.Ref.Descriptor.Generation, ExecutingIdentity: claim.Record.ExecutingIdentity,
		ObservationRevision: claim.Record.ObservationRevision, ObservedAt: claim.Record.ObservedAt,
		ValidUntil: claim.Record.ObservationValidUntil, AuthorizationValidUntil: execution.validUntil, Now: now,
	}
	matrix, err := client.ProvePermissions(ctx, authorization, execution.intent, IAMProofRequest{
		Account: target.Account, Project: target.Configuration.Project(), TroubleshooterAPIEnabled: true,
		Principals: desired.Principals, Configuration: target.Configuration, Preflight: preflight,
	})
	if err != nil {
		return iamT8IdentityEvidence{}, err
	}
	verifiedAt := client.clock().UTC()
	validUntil := earliestVerifiedClaimDeadline(preflight.ValidUntil(), execution.validUntil, matrix.ValidUntil)
	if !iamValidUTC(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(validUntil) {
		return iamT8IdentityEvidence{}, iamError(IAMFailureAuthorization, "T8 completion freshness")
	}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return iamT8IdentityEvidence{}, iamError(IAMFailureVerification, "T8 state revision")
	}
	return iamT8IdentityEvidence{
		stateRevision: revision, observedAt: now, validUntil: validUntil,
		accounts: append([]IAMServiceAccountObservation(nil), state.ServiceAccounts...),
		roles:    append([]IAMRoleObservation(nil), state.Roles...), permissions: matrix,
	}, nil
}

func (client *IAMClient) observeT8IdentityState(ctx context.Context, desired IAMIdentitiesDesired) (iamT8StatePayload, error) {
	if err := desired.validate(); err != nil {
		return iamT8StatePayload{}, err
	}
	command := commandContext{account: desired.Principals.Human.Email, project: desired.Principals.Project}
	existingAccounts, err := client.listServiceAccounts(ctx, command)
	if err != nil {
		return iamT8StatePayload{}, err
	}
	state := iamT8StatePayload{
		Schema: iamT8StateSchemaV1, CatalogVersion: IAMCatalogVersion,
		ServiceAccounts: make([]IAMServiceAccountObservation, 0, len(desired.Principals.ServiceAccounts())),
		Roles:           make([]IAMRoleObservation, 0, len(desired.Roles)), Policies: []iamT8PolicyObservation{},
	}
	for _, account := range desired.Principals.ServiceAccounts() {
		if _, present := existingAccounts[account.Email]; !present {
			return iamT8StatePayload{}, iamError(IAMFailureDrift, "T8 service account absent")
		}
		observed, observeErr := client.verifyServiceAccount(ctx, command, account.Email)
		if observeErr != nil {
			return iamT8StatePayload{}, observeErr
		}
		state.ServiceAccounts = append(state.ServiceAccounts, observed)
	}
	existingRoles, err := client.listRoles(ctx, command)
	if err != nil {
		return iamT8StatePayload{}, err
	}
	for _, definition := range desired.Roles {
		deleted, present := existingRoles[IAMCustomRoleName(command.project, definition.ID)]
		if !present || deleted {
			return iamT8StatePayload{}, iamError(IAMFailureDrift, "T8 role absent or deleted")
		}
		observed, observeErr := client.describeRole(ctx, command, definition.ID)
		if observeErr != nil {
			return iamT8StatePayload{}, observeErr
		}
		if !iamRoleMatches(observed, definition) {
			return iamT8StatePayload{}, iamError(IAMFailureDrift, "T8 role definition")
		}
		state.Roles = append(state.Roles, observed)
	}
	testMembers := iamT8TestMembers(desired.Principals)
	allMembers := iamT8AllMembers(desired.Principals)
	customRoles := iamT8RoleSet(desired.ProjectBindings, desired.SubnetBindings)
	project, err := client.readPolicy(ctx, iamProjectPolicyGetArguments(command))
	if err != nil {
		return iamT8StatePayload{}, err
	}
	if err := iamValidateT8Policy(project, desired.ProjectBindings, testMembers, customRoles, false); err != nil {
		return iamT8StatePayload{}, err
	}
	state.Policies = append(state.Policies, iamT8PolicySnapshot(IAMBindingTargetProject, command.project, "", project))
	subnetwork, err := client.readPolicy(ctx, iamSubnetworkPolicyGetArguments(command, desired.configuration.Subnet(), desired.configuration.Region()))
	if err != nil {
		return iamT8StatePayload{}, err
	}
	if err := iamValidateT8Policy(subnetwork, desired.SubnetBindings, testMembers, customRoles, true); err != nil {
		return iamT8StatePayload{}, err
	}
	state.Policies = append(state.Policies, iamT8PolicySnapshot(IAMBindingTargetSubnetwork, desired.configuration.Subnet(), desired.configuration.Region(), subnetwork))
	serviceAccountRoles := iamT8RoleSet(desired.ServiceAccountBindings)
	for _, account := range desired.Principals.ServiceAccounts() {
		expected := iamBindingsForResource(desired.ServiceAccountBindings, account.Email)
		policy, readErr := client.readPolicy(ctx, iamServiceAccountPolicyGetArguments(command, account.Email))
		if readErr != nil {
			return iamT8StatePayload{}, readErr
		}
		if err := iamValidateT8Policy(policy, expected, allMembers, serviceAccountRoles, true); err != nil {
			return iamT8StatePayload{}, err
		}
		state.Policies = append(state.Policies, iamT8PolicySnapshot(IAMBindingTargetServiceAccount, account.Email, "", policy))
	}
	return state, nil
}

func iamValidateT8Policy(policy iamPolicy, expected []IAMBindingSpec, governedMembers, governedRoles map[string]struct{}, exact bool) error {
	want := make(map[string]struct{}, len(expected))
	for _, spec := range expected {
		if !iamPolicyContains(policy, spec) {
			return iamError(IAMFailureDrift, "T8 binding absent")
		}
		want[iamT8BindingKey(spec.Role, spec.Member, spec.Condition)] = struct{}{}
	}
	for _, binding := range policy.Bindings {
		_, governedRole := governedRoles[binding.Role]
		for _, member := range binding.Members {
			_, governedMember := governedMembers[member]
			if !exact && !governedRole && !governedMember {
				continue
			}
			if _, allowed := want[iamT8BindingKey(binding.Role, member, binding.Condition)]; !allowed {
				return iamError(IAMFailureDrift, "T8 extra governed binding")
			}
		}
	}
	return nil
}

func iamT8BindingKey(role, member string, condition *IAMCondition) string {
	return role + "\x00" + member + "\x00" + iamConditionKey(condition)
}

func iamT8TestMembers(principals IAMPrincipalSet) map[string]struct{} {
	result := make(map[string]struct{}, 4)
	for _, principal := range principals.ServiceAccounts() {
		result[principal.Member] = struct{}{}
	}
	return result
}

func iamT8AllMembers(principals IAMPrincipalSet) map[string]struct{} {
	result := iamT8TestMembers(principals)
	result[principals.Human.Member] = struct{}{}
	result[principals.CI.Member] = struct{}{}
	return result
}

func iamT8RoleSet(groups ...[]IAMBindingSpec) map[string]struct{} {
	result := make(map[string]struct{})
	for _, group := range groups {
		for _, binding := range group {
			result[binding.Role] = struct{}{}
		}
	}
	return result
}

func iamT8PolicySnapshot(target IAMBindingTarget, resource, location string, policy iamPolicy) iamT8PolicyObservation {
	normalized := iamNormalizePolicy(policy)
	bindings := make([]iamPolicyBindingDocument, len(normalized.Bindings))
	for index, binding := range normalized.Bindings {
		bindings[index] = iamPolicyBindingDocument{
			Role: binding.Role, Members: append([]string(nil), binding.Members...), Condition: iamCloneCondition(binding.Condition),
		}
	}
	return iamT8PolicyObservation{Target: target, Resource: resource, Location: location, Etag: normalized.Etag, Version: normalized.Version, Bindings: bindings}
}
