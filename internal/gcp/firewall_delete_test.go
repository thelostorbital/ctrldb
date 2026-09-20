// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func firewallDeleteScript() []networkFakeStep {
	insertion := firewallInsertionFixture("test-iap-firewall")
	deletion := strings.ReplaceAll(strings.ReplaceAll(insertion, "operation-example", "operation-deletion"), `"operationType":"insert"`, `"operationType":"delete"`)
	return []networkFakeStep{ok(insertion), ok("[]"), ok("[]"), ok(presentFirewall("test-iap-firewall")), {stderr: "Deleted [synthetic resource]."}, ok(deletion), ok("[]")}
}

func TestFirewallCleanupClaimUsesOriginalNumericIdentityAndPersistsOutcome(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "interrupted"}[canceled], func(t *testing.T) {
			claim, target, now, audit := durableNetworkResourceCleanupFixture(t, true)
			script := firewallDeleteScript()
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
			}
			if canceled {
				script[4] = networkFakeStep{err: context.Canceled}
			}
			client, fake := testNetworkClient(t, script...)
			client.clock = func() time.Time { return now }
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if canceled {
				if err == nil || result.VerifiedAbsent {
					t.Fatal("interruption promoted to success")
				}
			} else if err != nil || !result.VerifiedAbsent || result.Deletion == nil {
				t.Fatalf("cleanup: %#v %v", result, err)
			}
			if result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("outcome not durable")
			}
			found := false
			for _, name := range audit.Names() {
				if name == result.ResultRef.Name {
					found = true
				}
			}
			if !found {
				t.Fatal("outcome missing from store")
			}
			if !strings.Contains(strings.Join(fake.calls[1], " "), "--format=json(id,networkInterfaces[].network)") {
				t.Fatal("NIC array projection missing")
			}
			if len(fake.calls) < 5 || strings.Join(fake.calls[4][:4], " ") != "compute firewall-rules delete "+iapIncarnation {
				t.Fatal("delete did not use original numeric ID")
			}
		})
	}
}

func TestFirewallCleanupRefusesWorkloadsReplacementAndUnknownInventory(t *testing.T) {
	for name, change := range map[string]func([]networkFakeStep){
		"workload": func(s []networkFakeStep) {
			s[1] = ok(`[{"id":"8001","networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-test-vpc"}]}]`)
		},
		"missing network":   func(s []networkFakeStep) { s[1] = ok(`[{"id":"8001","networkInterfaces":[{}]}]`) },
		"malformed network": func(s []networkFakeStep) { s[1] = ok(`[{"id":"8001","networkInterfaces":[{"network":"garbage"}]}]`) },
		"unknown inventory": func(s []networkFakeStep) { s[1] = ok(`null`) },
		"partial inventory": func(s []networkFakeStep) { s[1] = networkFakeStep{stdout: "[]", stderr: "partial result"} },
		"pending operation": func(s []networkFakeStep) { s[2] = ok(`[{"id":"7001"}]`) },
		"replacement": func(s []networkFakeStep) {
			s[3] = ok(strings.Replace(s[3].stdout, `"id":"`+iapIncarnation+`"`, `"id":"9999"`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			claim, target, now, _ := durableNetworkResourceCleanupFixture(t, true)
			script := firewallDeleteScript()
			change(script)
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
			}
			client, fake := testNetworkClient(t, script...)
			client.clock = func() time.Time { return now }
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if err == nil || result.VerifiedAbsent || result.ResultRef.Descriptor.Generation != 0 {
				t.Fatalf("unsafe cleanup: %#v %v", result, err)
			}
			assertNoCreate(t, fake.calls)
		})
	}
}

func TestFirewallCleanupRequiresFinalAbsenceAfterSuccessfulDelete(t *testing.T) {
	claim, target, now, _ := durableNetworkResourceCleanupFixture(t, true)
	script := firewallDeleteScript()
	script[6] = ok(`[{"id":"` + iapIncarnation + `"}]`)
	for i := range script {
		script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}
	client, fake := testNetworkClient(t, script...)
	client.clock = func() time.Time { return now }
	result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
	if err == nil || result.VerifiedAbsent || result.Deletion == nil || result.ResultRef.Descriptor.Generation == 0 {
		t.Fatalf("cleanup outcome lost or promoted: %#v %v", result, err)
	}
	deletes := 0
	for _, call := range fake.calls {
		if len(call) > 2 && call[2] == "delete" {
			deletes++
		}
	}
	if deletes != 1 {
		t.Fatal("delete retried")
	}
}
