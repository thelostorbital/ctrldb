// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type iamInterceptRunner struct {
	inner  runner.Runner
	before func(runner.Request)
	after  func(runner.Request, runner.Result)
}

func (interceptor iamInterceptRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if interceptor.before != nil {
		interceptor.before(request)
	}
	result, err := interceptor.inner.Run(ctx, request)
	if err == nil && interceptor.after != nil {
		interceptor.after(request, result)
	}
	return result, err
}

func TestIAMCreatePreservesOriginalIncarnationWhenReadFindsReplacement(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	var originalID, email string
	setIAMRunner(t, client, iamInterceptRunner{inner: simulator, after: func(request runner.Request, _ runner.Result) {
		if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts create ") && originalID == "" {
			email = request.Arguments[3] + "@" + testProject + ".iam.gserviceaccount.com"
			originalID = simulator.accounts[email]
			simulator.accounts[email] = "999999999999999999999"
		}
	}})
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), testDesired(t))
	assertIAMFailure(t, "post-create replacement", err, IAMFailureDrift)
	if len(record.CreatedServiceAccounts) != 1 || len(record.ServiceAccounts) != 1 || record.ServiceAccounts[0].UniqueID != originalID || originalID == "" {
		t.Fatal("lost original create response identity")
	}
	if simulator.accounts[email] != "999999999999999999999" || simulator.mutations != 1 {
		t.Fatal("mutated replacement or continued applying")
	}
	if !iamSHA256Pattern.MatchString(record.Revision) {
		t.Fatal("partial evidence is not sealed")
	}
}

func TestIAMRollbackNumericDeletionProtectsReplacementAtDispatch(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatal(err)
	}
	email := record.CreatedServiceAccounts[0]
	originalID := simulator.accounts[email]
	setIAMRunner(t, client, iamInterceptRunner{inner: simulator, before: func(request runner.Request) {
		if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts delete ") {
			if request.Arguments[3] != originalID {
				t.Fatal("deletion did not select original numeric ID")
			}
			simulator.accounts[email] = "999999999999999999999"
		}
	}})
	_, err = client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
	assertIAMFailure(t, "replacement at dispatch", err, IAMFailureProcess)
	if simulator.accounts[email] != "999999999999999999999" {
		t.Fatal("deleted replacement")
	}
	if simulator.countCalls("iam service-accounts delete") != 1 {
		t.Fatal("retried ambiguous or missing incarnation")
	}
}

func TestIAMRollbackVerifiesOriginalAbsenceDespiteSameNameReplacement(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatal(err)
	}
	email := record.CreatedServiceAccounts[0]
	originalID := simulator.accounts[email]
	setIAMRunner(t, client, iamInterceptRunner{inner: simulator, after: func(request runner.Request, _ runner.Result) {
		if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts delete ") && request.Arguments[3] == originalID {
			simulator.accounts[email] = "999999999999999999999"
		}
	}})
	result, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.DeletedServiceAccounts) != len(record.CreatedServiceAccounts) || simulator.accounts[email] != "999999999999999999999" {
		t.Fatal("original deletion was confused with replacement ownership")
	}
}

func TestIAMServiceAccountDeleteRendererRejectsNames(t *testing.T) {
	for _, invalid := range []string{"", "operator@example.invalid", "projects/example-project/serviceAccounts/123456789012345678901", "123x", "0", "00123"} {
		if _, err := iamServiceAccountDeleteArguments(commandContext{}, invalid); err == nil {
			t.Fatal("non-incarnation selector admitted")
		}
	}
}

func TestIAMDiscoveryReplacementStopsBeforeAnyMutation(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	email := desired.Principals.ServiceAccounts()[0].Email
	simulator.accounts[email] = "123456789012345678901"
	setIAMRunner(t, client, iamInterceptRunner{inner: simulator, after: func(request runner.Request, _ runner.Result) {
		if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts list ") {
			simulator.accounts[email] = "999999999999999999999"
		}
	}})
	_, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	assertIAMFailure(t, "discovery replacement", err, IAMFailureDrift)
	if simulator.mutations != 0 {
		t.Fatal("mutated after discovery incarnation drift")
	}
}

func TestIAMRoleMutationPreservesOriginalRevisionAcrossVerificationDrift(t *testing.T) {
	for _, action := range []string{"create", "update"} {
		for _, change := range []string{"etag", "definition"} {
			t.Run(action+"/"+change, func(t *testing.T) {
				simulator := newIAMSimulator(t)
				client := testIAMClient(t, simulator)
				desired := testDesired(t)
				roleID := desired.Roles[0].ID
				if action == "update" {
					simulator.roles[roleID] = iamSimulatedRole{document: iamRoleDocument{
						Title: "prior", Description: "prior", IncludedPermissions: []string{"compute.instances.get"}, Stage: "GA",
					}, etag: 4}
				}
				var original IAMRoleObservation
				setIAMRunner(t, client, iamInterceptRunner{inner: simulator, after: func(request runner.Request, _ runner.Result) {
					if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam roles "+action+" "+roleID+" ") {
						original = mustRole(t, simulator, roleID)
						changed := simulator.roles[roleID]
						changed.etag++
						if change == "definition" {
							changed.document.Title = "concurrent revision"
						}
						simulator.roles[roleID] = changed
					}
				}})
				record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
				assertIAMFailure(t, "post-mutation role drift", err, IAMFailureDrift)
				if len(record.Roles) != 1 || original.Etag == "" || !iamEqualRoleObservation(record.Roles[0], original) {
					t.Fatal("original role response replaced or lost")
				}
				if action == "create" && (len(record.CreatedRoles) != 1 || record.CreatedRoles[0] != roleID) {
					t.Fatal("lost creation evidence")
				}
				if action == "update" && (len(record.UpdatedRoles) != 1 || !iamEqualRoleObservation(record.UpdatedRoles[0].After, original)) {
					t.Fatal("lost update evidence")
				}
				if !iamSHA256Pattern.MatchString(record.Revision) || simulator.countCalls("projects set-iam-policy") != 0 {
					t.Fatal("unsealed partial record or continued mutation")
				}
				mutations := simulator.mutations
				_, err = client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
				assertIAMFailure(t, "rollback concurrent role revision", err, IAMFailureDrift)
				if simulator.mutations != mutations {
					t.Fatal("rollback mutated a concurrent revision")
				}
			})
		}
	}
}

func TestIAMCreationEvidenceRejectsWrongClaimOrUnownedObservation(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), testDesired(t))
	if err != nil {
		t.Fatal(err)
	}
	claim := control.VerifiedPhaseClaim{Record: control.BootstrapPhaseClaimV1{
		Project: record.Project, PlanDocumentSHA256: record.PlanDocumentSHA256, PlanV1Hash: record.PlanV1Hash,
		EnvelopeBindingSHA256: record.EnvelopeBindingSHA256, OperationID: record.OperationID, StepID: record.StepID,
		Attempt: record.Attempt, Phase: bootstrap.IntentIdentities,
	}, Ref: control.RecordRefV1{Descriptor: control.ProviderObjectDescriptorV1{Generation: record.ClaimGeneration}}}
	for _, account := range record.ServiceAccounts {
		claim.Record.Resources = append(claim.Record.Resources, control.ExpectedObservationV2{ResourceID: account.Email,
			Project: record.Project, Kind: bootstrap.ResourceServiceAccount, Name: account.Email, ProviderID: account.Name})
	}
	resources, err := lifecycleFailedIAMResults(claim, record)
	if err != nil || len(resources) != len(record.CreatedServiceAccounts) {
		t.Fatal("lost valid evidence", err)
	}
	changed := claim
	changed.Record.Attempt++
	if _, err := lifecycleFailedIAMResults(changed, record); err == nil {
		t.Fatal("accepted another attempt")
	}
	changed = claim
	changed.Ref.Descriptor.Generation++
	if _, err := lifecycleFailedIAMResults(changed, record); err == nil {
		t.Fatal("accepted another claim generation")
	}
	record.CreatedServiceAccounts = nil
	if _, err := lifecycleFailedIAMResults(claim, record); err == nil {
		t.Fatal("accepted tampered record")
	}
	record.Revision = ""
	record.Revision, err = iamHashCanonical(record)
	if err != nil {
		t.Fatal(err)
	}
	resources, err = lifecycleFailedIAMResults(claim, record)
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range resources {
		if resource.ServiceAccountCreation != nil {
			t.Fatal("adopted observation without create evidence")
		}
	}
}
