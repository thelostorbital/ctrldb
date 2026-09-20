// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func subnetDeleteScript() []networkFakeStep {
	var routes []networkRouteWire
	_ = json.Unmarshal([]byte(subnetRoutesFixture()), &routes)
	route, _ := json.Marshal(routes[1:])
	deletion := strings.ReplaceAll(strings.ReplaceAll(subnetInsertionFixture(), "operation-example", "operation-deletion"), `"operationType":"insert"`, `"operationType":"delete"`)
	return []networkFakeStep{ok(subnetInsertionFixture()), ok(string(route)), ok("[]"), ok("[]"), ok("[]"), ok("[]"), ok("[]"), ok(presentSubnet), ok("[]"), ok(deletion), ok("[]"), ok("[]")}
}

func TestSubnetCleanupDurableClaimAndVerifiedAbsence(t *testing.T) {
	for _, scenario := range []string{"success", "canceled", "subnet remains", "route remains", "operation wrong region"} {
		t.Run(scenario, func(t *testing.T) {
			claim, target, now, audit := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
			script := subnetDeleteScript()
			switch scenario {
			case "canceled":
				script[8] = networkFakeStep{err: context.Canceled}
			case "subnet remains":
				script[10] = ok(`[{"id":"1002"}]`)
			case "route remains":
				script[11] = ok(`[{"id":"3002"}]`)
			case "operation wrong region":
				script[9].stdout = strings.ReplaceAll(script[9].stdout, "regions/us-central1/", "regions/us-east1/")
			}
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
			}
			client, fake := testNetworkClient(t, script...)
			client.clock = func() time.Time { return now }
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if (err == nil) != (scenario == "success") || result.VerifiedAbsent != (scenario == "success") {
				t.Fatalf("incorrect outcome: %#v %v", result, err)
			}
			if result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("no durable outcome")
			}
			found := false
			for _, name := range audit.Names() {
				if name == result.ResultRef.Name {
					found = true
				}
			}
			if !found {
				t.Fatal("outcome missing from immutable audit store")
			}
			deletes := 0
			for _, call := range fake.calls {
				if len(call) > 4 && call[3] == "delete" {
					deletes++
					if call[4] != subnetIncarnation || !strings.Contains(strings.Join(call, " "), "--region=us-central1") {
						t.Fatal("delete lacks original ID and region")
					}
				}
			}
			if deletes != 1 {
				t.Fatalf("delete count %d", deletes)
			}
			before := len(fake.calls)
			if _, err := client.CompensateNetworkClaim(context.Background(), claim, target); err == nil {
				t.Fatal("consumed capability reused")
			}
			for _, call := range fake.calls[before:] {
				if len(call) > 3 && call[3] == "delete" {
					t.Fatal("cleanup retried")
				}
			}
		})
	}
}

func TestSubnetCleanupRejectsDependenciesAndDriftBeforeDispatch(t *testing.T) {
	subnet := computeBase + "regions/us-central1/subnetworks/ctrldb-test-subnet"
	for name, change := range map[string]func([]networkFakeStep){
		"insertion wrong region": func(s []networkFakeStep) {
			s[0].stdout = strings.ReplaceAll(s[0].stdout, "regions/us-central1/", "regions/us-east1/")
		},
		"route missing":  func(s []networkFakeStep) { s[1] = ok("[]") },
		"route replaced": func(s []networkFakeStep) { s[1].stdout = strings.ReplaceAll(s[1].stdout, `"3002"`, `"9999"`) },
		"workload": func(s []networkFakeStep) {
			s[2] = ok(`[{"id":"9001","networkInterfaces":[{"subnetwork":"` + subnet + `"}]}]`)
		},
		"partial workload": func(s []networkFakeStep) { s[2] = ok(`[{"id":"9001"}]`) },
		"address":          func(s []networkFakeStep) { s[3] = ok(`[{"id":"9001","subnetwork":"` + subnet + `"}]`) },
		"forwarding rule":  func(s []networkFakeStep) { s[4] = ok(`[{"id":"9001","subnetwork":"` + subnet + `"}]`) },
		"router": func(s []networkFakeStep) {
			s[5] = ok(`[{"id":"9001","network":"` + computeBase + `global/networks/ctrldb-test-vpc"}]`)
		},
		"null inventory":      func(s []networkFakeStep) { s[3] = ok("null") },
		"duplicate inventory": func(s []networkFakeStep) { s[3] = ok(`[{"id":"9001"},{"id":"9001"}]`) },
		"pending operation":   func(s []networkFakeStep) { s[6] = ok(`[{"id":"9001"}]`) },
		"replacement":         func(s []networkFakeStep) { s[7].stdout = strings.ReplaceAll(s[7].stdout, `"1002"`, `"9999"`) },
	} {
		t.Run(name, func(t *testing.T) {
			claim, target, now, _ := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
			script := subnetDeleteScript()
			change(script)
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
			}
			client, fake := testNetworkClient(t, script...)
			client.clock = func() time.Time { return now }
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if err == nil || result.VerifiedAbsent || result.ResultRef.Descriptor.Generation != 0 {
				t.Fatalf("invalid dispatch: %#v %v", result, err)
			}
			for _, call := range fake.calls {
				if len(call) > 3 && call[3] == "delete" {
					t.Fatal("mutation before valid revalidation")
				}
			}
		})
	}
}
