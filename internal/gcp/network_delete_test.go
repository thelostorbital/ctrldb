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

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func deletionItem(t *testing.T) compensableNetworkResource {
	t.Helper()
	intent := networkIntent(bootstrap.IntentNetwork)
	target := networkTarget(t)
	client, _ := testNetworkClient(t)
	authorization := networkAuthorization(intent, target.Preflight)
	plan, err := client.admit(authorization, intent, networkStepResources(intent.Kind), target)
	if err != nil {
		t.Fatal(err)
	}
	records := createdRecords(authorization, intent, intent.ResourceIDs...)
	proof, err := verifyNetworkInsertion([]byte(networkInsertionFixture()), plan[0],
		networkCreationWire{ID: networkIncarnation, Name: records[0].Name, CreationTimestamp: fixedClock()}, fixedClock(), fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	proof.Routes, err = parseCreatedNetworkRoutes([]byte(networkRoutesFixture()), plan[0], *proof)
	if err != nil {
		t.Fatal(err)
	}
	records[0].CreationEvidence = proof
	items, err := admitCompensation(plan, authorization, intent, records)
	if err != nil {
		t.Fatal(err)
	}
	return items[0]
}

func networkDeletionFixture() string {
	return strings.ReplaceAll(strings.ReplaceAll(networkInsertionFixture(), "operation-example", "operation-deletion"), `"operationType":"insert"`, `"operationType":"delete"`)
}

func networkDeleteScript() []networkFakeStep {
	return []networkFakeStep{ok(networkInsertionFixture()), ok(networkRoutesFixture()), ok("[]"), ok("[]"), ok("[]"), ok("[]"),
		ok(presentNetwork), {stderr: "Deleted [synthetic resource]."}, ok(networkDeletionFixture()), ok("[]"), ok("[]")}
}

func TestRecordedNetworkDeletionUsesOnlyNumericIdentity(t *testing.T) {
	item := deletionItem(t)
	client, fake := testNetworkClient(t, networkDeleteScript()...)
	checks := 0
	receipt, err := client.deleteRecordedNetwork(context.Background(), item, func() error { checks++; return nil })
	if err != nil || receipt == nil || receipt.IncarnationID != networkIncarnation || checks != 1 || len(fake.calls) != 11 {
		t.Fatalf("deletion: %#v, %v, checks %d calls %d", receipt, err, checks, len(fake.calls))
	}
	call := fake.calls[7]
	if len(call) < 4 || strings.Join(call[:4], " ") != "compute networks delete 1001" {
		t.Fatalf("delete does not use exact numeric ID: %q", call)
	}
	for _, arg := range call {
		if strings.Contains(arg, "ctrldb-test-vpc") {
			t.Fatal("name-only fallback")
		}
	}
}

func TestRecordedNetworkDeletionRejectsUnprovenOwnership(t *testing.T) {
	for name, change := range map[string]func(*NetworkCreationEvidence){
		"missing routes":       func(p *NetworkCreationEvidence) { p.Routes = nil },
		"wrong incarnation":    func(p *NetworkCreationEvidence) { p.IncarnationID = "9999" },
		"wrong insertion id":   func(p *NetworkCreationEvidence) { p.OperationID = "9999" },
		"wrong insertion name": func(p *NetworkCreationEvidence) { p.OperationName = "operation-foreign" },
		"different route":      func(p *NetworkCreationEvidence) { p.Routes[0].IncarnationID = "9999" },
		"future creation":      func(p *NetworkCreationEvidence) { p.CreationTime = p.EndTime.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			item := deletionItem(t)
			change(item.record.CreationEvidence)
			client, fake := testNetworkClient(t, networkDeleteScript()...)
			if _, err := client.deleteRecordedNetwork(context.Background(), item, func() error { return nil }); err == nil {
				t.Fatal("unproven ownership accepted")
			}
			assertNoCreate(t, fake.calls)
		})
	}
}

func TestRecordedNetworkDeletionRefusesDependencyAndIdentityDrift(t *testing.T) {
	for index := 0; index < 7; index++ {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			script := networkDeleteScript()
			script[index] = ok(`[{"id":"9999"}]`)
			client, fake := testNetworkClient(t, script...)
			if _, err := client.deleteRecordedNetwork(context.Background(), deletionItem(t), func() error { return nil }); err == nil {
				t.Fatal("drift accepted")
			}
			assertNoCreate(t, fake.calls)
		})
	}
	script := networkDeleteScript()
	script[6] = ok(strings.Replace(presentNetwork, `"1001"`, `"9999"`, 1))
	client, fake := testNetworkClient(t, script...)
	if _, err := client.deleteRecordedNetwork(context.Background(), deletionItem(t), func() error { return nil }); err == nil {
		t.Fatal("replacement accepted")
	}
	assertNoCreate(t, fake.calls)
}

func TestRecordedNetworkDeletionRechecksAuthorizationBeforeDispatch(t *testing.T) {
	client, fake := testNetworkClient(t, networkDeleteScript()...)
	expired := errors.New("expired approval")
	_, err := client.deleteRecordedNetwork(context.Background(), deletionItem(t), func() error { return expired })
	if !errors.Is(err, expired) || len(fake.calls) != 7 {
		t.Fatalf("authorization: %v calls %d", err, len(fake.calls))
	}
	assertNoCreate(t, fake.calls)
}

func TestRecordedNetworkDeletionNeverRetriesAmbiguousDispatch(t *testing.T) {
	for _, failure := range []networkFakeStep{{err: context.Canceled}, {exitCode: 1}, {exitCode: 1, stderr: "SYNTHETIC sensitive error"}} {
		script := networkDeleteScript()
		script[7] = failure
		client, fake := testNetworkClient(t, script...)
		_, err := client.deleteRecordedNetwork(context.Background(), deletionItem(t), func() error { return nil })
		assertNetworkFailure(t, "ambiguous delete", err, NetworkFailureProcess, domain.MutationUnknown)
		if len(fake.calls) != 8 {
			t.Fatalf("retried or inferred outcome: %d calls", len(fake.calls))
		}
	}
}

func TestRecordedNetworkDeletionRequiresIndependentCompletionAndAbsence(t *testing.T) {
	for index := 8; index < 11; index++ {
		for _, failure := range []networkFakeStep{ok("null"), ok(`[{"id":"1001"}]`), {exitCode: 1}, {err: context.Canceled}} {
			script := networkDeleteScript()
			script[index] = failure
			client, fake := testNetworkClient(t, script...)
			receipt, err := client.deleteRecordedNetwork(context.Background(), deletionItem(t), func() error { return nil })
			mutation := domain.MutationOccurred
			if index == 8 {
				mutation = domain.MutationUnknown
			}
			assertNetworkFailure(t, "unverified cleanup", err, NetworkFailureUnverified, mutation)
			if (receipt != nil) != (index > 8) || len(fake.calls) != index+1 {
				t.Fatalf("lost evidence or retried: %#v calls %d", receipt, len(fake.calls))
			}
		}
	}
}

func TestNetworkDeletionOperationRejectsWrongOrAmbiguousEvidence(t *testing.T) {
	item := deletionItem(t)
	for name, mutate := range map[string]func(*networkInsertionWire){
		"wrong target": func(op *networkInsertionWire) { op.TargetID = "9999" },
		"wrong project": func(op *networkInsertionWire) {
			op.TargetLink = strings.Replace(op.TargetLink, "example-project", "foreign-project", 1)
		},
		"wrong account": func(op *networkInsertionWire) { op.User = "foreign@example.invalid" },
		"wrong type":    func(op *networkInsertionWire) { op.OperationType = "insert" },
		"pending":       func(op *networkInsertionWire) { op.Status = "RUNNING" },
		"error": func(op *networkInsertionWire) {
			op.Error = json.RawMessage(`{"errors":[{"code":"RESOURCE_IN_USE_BY_ANOTHER_RESOURCE"}]}`)
		},
		"future":        func(op *networkInsertionWire) { op.EndTime = op.EndTime.Add(time.Second) },
		"missing start": func(op *networkInsertionWire) { op.InsertTime = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			var ops []networkInsertionWire
			if err := json.Unmarshal([]byte(networkDeletionFixture()), &ops); err != nil {
				t.Fatal(err)
			}
			mutate(&ops[0])
			data, err := json.Marshal(ops)
			if err != nil {
				t.Fatal(err)
			}
			data = []byte(strings.Replace(string(data), `,"error":null`, "", 1))
			if _, err := verifyNetworkDeletion(data, item.expected, networkIncarnation, fixedClock(), fixedClock()); err == nil {
				t.Fatal("accepted bad delete evidence")
			}
		})
	}
	duplicated := strings.TrimSuffix(networkDeletionFixture(), "]") + "," + strings.TrimPrefix(networkDeletionFixture(), "[")
	if _, err := verifyNetworkDeletion([]byte(duplicated), item.expected, networkIncarnation, fixedClock(), fixedClock()); err == nil {
		t.Fatal("ambiguous operations accepted")
	}
}

// Numeric-ID deletes return a numeric targetLink in actual Compute operation
// responses. The targetId must still bind the exact original incarnation.
func TestNetworkDeletionAcceptsNumericTargetLink(t *testing.T) {
	item := deletionItem(t)
	data := strings.ReplaceAll(networkDeletionFixture(), "global/networks/ctrldb-test-vpc", "global/networks/"+networkIncarnation)
	if _, err := verifyNetworkDeletion([]byte(data), item.expected, networkIncarnation, fixedClock(), fixedClock()); err != nil {
		t.Fatal(err)
	}
	wrong := strings.ReplaceAll(data, "global/networks/"+networkIncarnation, "global/networks/9999")
	if _, err := verifyNetworkDeletion([]byte(wrong), item.expected, networkIncarnation, fixedClock(), fixedClock()); err == nil {
		t.Fatal("foreign numeric target link accepted")
	}
}
