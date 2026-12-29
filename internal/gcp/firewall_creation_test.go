// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func firewallCreationFixture(id string) string {
	var observed []networkCreationWire
	// Project the same provider identity as the independently observed firewall.
	var raw []map[string]json.RawMessage
	_ = json.Unmarshal([]byte(presentFirewall(id)), &raw)
	encoded, _ := json.Marshal(raw)
	_ = json.Unmarshal(encoded, &observed)
	observed[0].CreationTimestamp = fixedClock()
	encoded, _ = json.Marshal(observed)
	return string(encoded)
}

func firewallInsertionFixture(id string) string {
	var created []networkCreationWire
	_ = json.Unmarshal([]byte(firewallCreationFixture(id)), &created)
	var operations []networkInsertionWire
	_ = json.Unmarshal([]byte(networkInsertionFixture()), &operations)
	operations[0].TargetID = created[0].ID
	operations[0].TargetLink = created[0].SelfLink
	encoded, _ := json.Marshal(operations)
	return strings.Replace(string(encoded), `,"error":null`, "", 1)
}

func TestFirewallCreationRetainsOriginalIdentityOnReplacement(t *testing.T) {
	intent := networkIntent(bootstrap.IntentFirewall)
	target := networkTarget(t)
	replacement := strings.Replace(presentFirewall("test-iap-firewall"), `"id":"`+iapIncarnation+`"`, `"id":"9999"`, 1)
	client, fake := testNetworkClient(t, ok("[]"), ok("[]"),
		networkFakeStep{stdout: firewallCreationFixture("test-iap-firewall"), stderr: "Created [synthetic resource]."},
		ok(firewallInsertionFixture("test-iap-firewall")), ok(replacement))
	result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	assertNetworkFailure(t, "firewall replacement", err, NetworkFailureUnverified, domain.MutationOccurred)
	if len(result.Created) != 1 || result.Created[0].IncarnationID != iapIncarnation ||
		result.Created[0].CreationEvidence == nil || result.Created[0].CreationEvidence.OperationID != "2001" || countCreates(fake.calls) != 1 {
		t.Fatalf("original creation lost or retried: %#v", result)
	}
	proof := lifecycleNetworkCreation(result.Created[0].CreationEvidence)
	if proof.IncarnationID != iapIncarnation || len(proof.Routes) != 0 {
		t.Fatalf("wrong durable evidence: %#v", proof)
	}
}

func TestFirewallCreationRequiresAuthoritativeInsertion(t *testing.T) {
	for name, wire := range map[string]string{
		"missing":       "[]",
		"wrong target":  strings.Replace(firewallInsertionFixture("test-iap-firewall"), `"targetId":"`+iapIncarnation+`"`, `"targetId":"9999"`, 1),
		"wrong account": strings.Replace(firewallInsertionFixture("test-iap-firewall"), networkTestAccount, "other@example.invalid", 1),
		"unfinished":    strings.Replace(firewallInsertionFixture("test-iap-firewall"), `"DONE"`, `"RUNNING"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			intent := networkIntent(bootstrap.IntentFirewall)
			target := networkTarget(t)
			client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok(firewallCreationFixture("test-iap-firewall")), ok(wire))
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			assertNetworkFailure(t, name, err, NetworkFailureUnverified, domain.MutationUnknown)
			if len(result.Created) != 0 || countCreates(fake.calls) != 1 || len(fake.calls) != 4 {
				t.Fatalf("unproven custody or retry: %#v", result)
			}
		})
	}
}

func TestFirewallCreationRefusesPendingOperationBeforeMutation(t *testing.T) {
	intent := networkIntent(bootstrap.IntentFirewall)
	target := networkTarget(t)
	client, fake := testNetworkClient(t, ok("[]"), ok(`[{"id":"2001","status":"RUNNING"}]`))
	result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	assertNetworkFailure(t, "pending firewall insert", err, NetworkFailureUnverified, domain.MutationNotOccurred)
	if len(result.Created) != 0 {
		t.Fatal("claimed creation")
	}
	assertNoCreate(t, fake.calls)
}
