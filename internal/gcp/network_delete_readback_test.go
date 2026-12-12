// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func numericDeleteReadbackFixture(t *testing.T) (*ReadClient, string, networkDeletionSubmission, []byte, time.Time) {
	t.Helper()
	client, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	target, raw, dispatched, received := networkDeleteSubmissionFixture(t, "RUNNING")
	submission, err := parseNetworkDeletionSubmission(raw, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	var complete map[string]any
	if err := json.Unmarshal(raw, &complete); err != nil {
		t.Fatal(err)
	}
	complete["status"], complete["progress"], complete["endTime"] = "DONE", 100, dispatched.Add(5*time.Second)
	done, err := json.Marshal(complete)
	if err != nil {
		t.Fatal(err)
	}
	client.clock = func() time.Time { return received.Add(3 * time.Second) }
	scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(raw), string(done))
	return client, sdk, submission, done, received.Add(20 * time.Second)
}

func TestNumericNetworkDeleteReadbackRequiresTwoCompleteInventories(t *testing.T) {
	client, sdk, submission, done, until := numericDeleteReadbackFixture(t)
	scriptResponseSequence(t, sdk, "compute_networks_list", "[]", "[]")
	scriptResponseSequence(t, sdk, "compute_routes_list", "[]", "[]")
	got, err := client.observeOriginalNetworkDeletion(context.Background(), submission, "123456789", "ctrldb-example-network", "7001", "default-route-example", until, time.Millisecond)
	if err != nil || !sameOperation(got.operation, done) || got.observedAt.IsZero() {
		t.Fatal("original delete and absence not established", err)
	}
	for i := range 2 {
		// Encoders may end the canonical inventory with a newline.
		if strings.TrimSpace(string(got.networkInventory[i])) != "[]" || strings.TrimSpace(string(got.routeInventory[i])) != "[]" {
			t.Fatal("a complete independent inventory was omitted")
		}
	}
	opReads, networkReads, routeReads := 0, 0, 0
	for _, call := range commandLog(t, sdk) {
		switch {
		case strings.Contains(call, "compute operations describe operation-example "):
			opReads++
		case strings.Contains(call, "compute networks list "):
			networkReads++
			if strings.Contains(call, "--filter") || strings.Contains(call, "--limit") {
				t.Fatal("network inventory was truncated")
			}
		case strings.Contains(call, "compute routes list "):
			routeReads++
			if strings.Contains(call, "--filter") || strings.Contains(call, "--limit") {
				t.Fatal("route inventory was truncated")
			}
		}
		if strings.Contains(call, " operations list") || strings.Contains(call, " networks delete ") || strings.Contains(call, " networks create ") {
			t.Fatal("readback searched or mutated provider")
		}
	}
	if opReads != 2 || networkReads != 2 || routeReads != 2 {
		t.Fatal("incomplete original-operation or inventory readback", opReads, networkReads, routeReads)
	}
}

func TestNumericNetworkDeleteReadbackRefusesPresenceAndAmbiguity(t *testing.T) {
	for _, fault := range []string{"original network", "network replacement", "original route", "route replacement", "second pass network", "malformed inventory", "provider denied", "invalid route ID", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk, submission, done, until := numericDeleteReadbackFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			networks := []string{"[]", "[]"}
			routes := []string{"[]", "[]"}
			routeID := "7001"
			switch fault {
			case "original network":
				networks[0] = `[{"id":"2001","name":"ctrldb-example-network"}]`
			case "network replacement":
				networks[0] = `[{"id":"2999","name":"ctrldb-example-network"}]`
			case "original route":
				routes[0] = `[{"id":"7001","name":"default-route-example"}]`
			case "route replacement":
				routes[0] = `[{"id":"7999","name":"default-route-example"}]`
			case "second pass network":
				networks[1] = `[{"id":"2001","name":"ctrldb-example-network"}]`
			case "malformed inventory":
				networks[0] = `null`
			case "invalid route ID":
				routeID = "route-name"
			case "canceled":
				cancel()
			}
			if fault == "provider denied" {
				scriptResponse(t, sdk, "compute_networks_list", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponseSequence(t, sdk, "compute_networks_list", networks...)
			}
			scriptResponseSequence(t, sdk, "compute_routes_list", routes...)
			got, err := client.observeOriginalNetworkDeletion(ctx, submission, "123456789", "ctrldb-example-network", routeID, "default-route-example", until, time.Millisecond)
			if err == nil || !got.observedAt.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("ambiguous cleanup accepted or leaked provider text", fault)
			}
			if fault != "invalid route ID" && fault != "canceled" && !sameOperation(got.operation, done) {
				t.Fatal("completed original operation lost on inventory failure")
			}
			if (fault == "invalid route ID" || fault == "canceled") && len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid inputs reached provider")
			}
		})
	}
}

func TestNumericNetworkDeleteInventoryRejectsMalformedAndDuplicateRows(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `[{"id":"2001"}]`, `[{"id":"0","name":"other-network"}]`,
		`[{"id":"3001","name":"ctrldb-example-network"}]`, `[{"id":"2001","name":"other-network"}]`,
		`[{"id":"3001","name":"other-network"},{"id":"3001","name":"second-network"}]`,
		`[{"id":"3001","name":"other-network"},{"id":"3002","name":"other-network"}]`,
		`[{"id":"3001","name":"other-network","unknown":true}]`,
		`[{"id":"3001","ID":"3002","name":"other-network"}]`, `[] {}`,
	} {
		if absentFromCompleteNetworkInventory([]byte(raw), "2001", "ctrldb-example-network") {
			t.Fatal("ambiguous full inventory accepted", raw)
		}
	}
	for _, raw := range []string{`[]`, `[{"id":"3001","name":"other-network"}]`} {
		if !absentFromCompleteNetworkInventory([]byte(raw), "2001", "ctrldb-example-network") {
			t.Fatal("complete inventory rejected", raw)
		}
	}
}
