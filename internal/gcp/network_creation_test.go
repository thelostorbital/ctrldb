// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func networkCreationFixture() string {
	data, _ := json.Marshal([]networkCreationWire{{ID: networkIncarnation, Name: "ctrldb-test-vpc",
		SelfLink: computeBase + "global/networks/ctrldb-test-vpc", CreationTimestamp: fixedClock()}})
	return string(data)
}

func networkInsertionFixture() string {
	data, _ := json.Marshal([]networkInsertionWire{{ID: "2001", Name: "operation-example",
		SelfLink: computeBase + "global/operations/operation-example", TargetID: networkIncarnation,
		TargetLink: computeBase + "global/networks/ctrldb-test-vpc", OperationType: "insert", Status: "DONE",
		User: networkTestAccount, InsertTime: fixedClock(), EndTime: fixedClock()}})
	// An absent error field is how the SDK projection represents success.
	return strings.Replace(string(data), `,"error":null`, "", 1)
}

func TestNetworkCreationBindsProviderOperationBeforePostObservation(t *testing.T) {
	intent := networkIntent(bootstrap.IntentNetwork)
	target := networkTarget(t)
	client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), networkFakeStep{stdout: networkCreationFixture(), stderr: "Created [synthetic resource]."},
		ok(networkInsertionFixture()), ok(networkRoutesFixture()), ok(strings.Replace(presentNetwork, `"1001"`, `"9999"`, 1)))
	result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	assertNetworkFailure(t, "replacement after insertion", err, NetworkFailureUnverified, domain.MutationOccurred)
	if len(result.Created) != 1 || result.Created[0].IncarnationID != networkIncarnation || result.Created[0].CreationEvidence == nil ||
		result.Created[0].CreationEvidence.OperationID != "2001" || countCreates(fake.calls) != 1 {
		t.Fatalf("creation identity was lost or replaced: %#v", result)
	}
}

func TestNetworkCreationRejectsUnverifiedInsertionWithoutRetry(t *testing.T) {
	for name, change := range map[string]func(*networkInsertionWire){
		"wrong target": func(op *networkInsertionWire) { op.TargetID = "9999" },
		"wrong project": func(op *networkInsertionWire) {
			op.TargetLink = strings.Replace(op.TargetLink, "example-project", "foreign-project", 1)
		},
		"wrong operation project": func(op *networkInsertionWire) {
			op.SelfLink = strings.Replace(op.SelfLink, "example-project", "foreign-project", 1)
		},
		"wrong account":        func(op *networkInsertionWire) { op.User = "other@example.invalid" },
		"wrong type":           func(op *networkInsertionWire) { op.OperationType = "delete" },
		"pending":              func(op *networkInsertionWire) { op.Status = "RUNNING" },
		"old insertion":        func(op *networkInsertionWire) { op.InsertTime = op.InsertTime.Add(-time.Second) },
		"future completion":    func(op *networkInsertionWire) { op.EndTime = op.EndTime.Add(time.Second) },
		"missing operation id": func(op *networkInsertionWire) { op.ID = "" },
		"provider error":       func(op *networkInsertionWire) { op.Error = json.RawMessage(`{"errors":[{"code":"FAILED"}]}`) },
	} {
		t.Run(name, func(t *testing.T) {
			var ops []networkInsertionWire
			if err := json.Unmarshal([]byte(networkInsertionFixture()), &ops); err != nil {
				t.Fatal(err)
			}
			change(&ops[0])
			data, err := json.Marshal(ops)
			if err != nil {
				t.Fatal(err)
			}
			wire := strings.Replace(string(data), `,"error":null`, "", 1)
			intent := networkIntent(bootstrap.IntentNetwork)
			target := networkTarget(t)
			client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), ok(networkCreationFixture()), ok(wire))
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			assertNetworkFailure(t, name, err, NetworkFailureUnverified, domain.MutationUnknown)
			if len(result.Created) != 0 || len(fake.calls) != 5 || countCreates(fake.calls) != 1 {
				t.Fatalf("unverified ownership or retry: %#v", result)
			}
		})
	}
}

func TestNetworkCreationRejectsMalformedSuccessResponse(t *testing.T) {
	for _, wire := range []string{"", "[]", "{}", "null", networkCreationFixture() + "[]",
		strings.Replace(networkCreationFixture(), `"id":"1001"`, `"id":"1001","ID":"9999"`, 1),
		strings.Replace(networkCreationFixture(), "example-project", "foreign-project", 1)} {
		intent := networkIntent(bootstrap.IntentNetwork)
		target := networkTarget(t)
		client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), ok(wire))
		result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
		// The creation readback admits only an object body; any other body
		// fails at the transport (process), an unprovable object fails
		// verification. Either way the outcome stays unknown.
		kind := NetworkFailureProcess
		if strings.HasPrefix(wire, "{") || strings.Count(wire, "[{") == 1 && !strings.HasSuffix(wire, "][]") {
			kind = NetworkFailureUnverified
		}
		assertNetworkFailure(t, "malformed creation "+wire, err, kind, domain.MutationUnknown)
		if len(result.Created) != 0 || len(fake.calls) != 4 {
			t.Fatalf("unverified ownership: %#v", result)
		}
	}
}

func networkRoutesFixture() string {
	priority := uint64(1000)
	data, _ := json.Marshal([]networkRouteWire{{ID: "3001", Name: "default-route-example", SelfLink: computeBase + "global/routes/default-route-example",
		Network: computeBase + "global/networks/ctrldb-test-vpc", CreationTimestamp: fixedClock(), Destination: "0.0.0.0/0", Gateway: computeBase + "global/gateways/default-internet-gateway", Priority: &priority}})
	return string(data)
}

func TestNetworkCreationKeepsVerifiedParentWhenRouteEvidenceFails(t *testing.T) {
	for _, wire := range []string{"[]", "null", "{}", networkRoutesFixture() + "[]", strings.Replace(networkRoutesFixture(), "example-project", "foreign-project", 1), strings.Replace(networkRoutesFixture(), "0.0.0.0/0", "10.0.0.0/8", 1), strings.Replace(networkRoutesFixture(), `"priority":1000`, `"priority":1`, 1), strings.Replace(networkRoutesFixture(), `"tags":null`, `"tags":["foreign"]`, 1), strings.Replace(networkRoutesFixture(), fixedClock().Format(time.RFC3339Nano), fixedClock().Add(-time.Second).Format(time.RFC3339Nano), 1)} {
		intent := networkIntent(bootstrap.IntentNetwork)
		target := networkTarget(t)
		client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), ok(networkCreationFixture()), ok(networkInsertionFixture()), ok(wire))
		result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
		assertNetworkFailure(t, "route evidence", err, NetworkFailureUnverified, domain.MutationOccurred)
		if len(result.Created) != 1 || result.Created[0].IncarnationID != networkIncarnation || result.Created[0].CreationEvidence == nil || len(result.Created[0].CreationEvidence.Routes) != 0 || len(fake.calls) != 6 {
			t.Fatalf("parent ownership lost or unproven routes accepted: %#v", result)
		}
	}
}

func TestNetworkCreationEvidencePreflightFailuresNeverCreate(t *testing.T) {
	for _, failure := range []networkFakeStep{{exitCode: 1, stderr: "permission denied"}, {stdout: "null"}, {stdout: "{}"}, {stdout: "[]", stderr: "partial inventory"}, {stdout: `[{"id":"9001","status":"RUNNING"}]`}} {
		for _, routeFailure := range []bool{false, true} {
			intent := networkIntent(bootstrap.IntentNetwork)
			target := networkTarget(t)
			script := []networkFakeStep{ok("[]")}
			if routeFailure {
				script = append(script, ok("[]"))
			}
			script = append(script, failure)
			client, fake := testNetworkClient(t, script...)
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if err == nil || len(result.Created) != 0 {
				t.Fatalf("preflight accepted: %#v, %v", result, err)
			}
			var typed *NetworkError
			if !errors.As(err, &typed) || typed.Mutation() != domain.MutationNotOccurred {
				t.Fatalf("preflight mutation classification: %v", err)
			}
			assertNoCreate(t, fake.calls)
		}
	}
}

func TestNetworkCreationRechecksApprovalAfterEvidencePreflight(t *testing.T) {
	intent := networkIntent(bootstrap.IntentNetwork)
	target := networkTarget(t)
	client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"))
	client.clock = func() time.Time {
		if len(fake.calls) >= 3 {
			return target.Preflight.ValidUntil()
		}
		return fixedClock()
	}
	result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	assertNetworkFailure(t, "expired during evidence reads", err, NetworkFailureAuthorization, domain.MutationNotOccurred)
	if len(result.Created) != 0 || len(fake.calls) != 3 {
		t.Fatalf("expired approval reached create: %#v", result)
	}
	assertNoCreate(t, fake.calls)
}

func TestNetworkPartialCreationSurvivesLifecycleConversion(t *testing.T) {
	intent := networkIntent(bootstrap.IntentNetwork)
	target := networkTarget(t)
	authorization := networkAuthorization(intent, target.Preflight)
	client, _ := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), ok(networkCreationFixture()), ok(networkInsertionFixture()), ok("[]"))
	result, err := client.ApplyStep(context.Background(), authorization, intent, networkStepResources(intent.Kind), target)
	if err == nil || len(result.Created) != 1 {
		t.Fatalf("expected partial creation: %v", err)
	}
	desired := networkStepResources(intent.Kind)[0]
	claim := control.VerifiedPhaseClaim{Record: control.BootstrapPhaseClaimV1{
		OperationID: authorization.OperationID, StepID: intent.StepID, Attempt: authorization.Attempt,
		Resources: []control.ExpectedObservationV2{{ResourceID: desired.ID, ProviderID: desired.ProviderID, DesiredStateFingerprint: desired.DesiredStateFingerprint}}}}
	resources := lifecycleFailedNetworkResults(claim, result)
	if len(resources) != 1 || resources[0].Outcome != control.ResultUnknown || resources[0].NetworkCreation == nil ||
		resources[0].NetworkCreation.IncarnationID != networkIncarnation || len(resources[0].NetworkCreation.Routes) != 0 {
		t.Fatalf("partial provider evidence lost: %#v", resources)
	}
	result.Created[0].CreationEvidence.IncarnationID = "9999"
	if resources[0].NetworkCreation.IncarnationID != networkIncarnation {
		t.Fatal("result aliases mutable provider evidence")
	}
	result.Created[0].OperationID = "foreign-operation"
	if lifecycleFailedNetworkResults(claim, result)[0].NetworkCreation != nil {
		t.Fatal("accepted foreign operation evidence")
	}
}
