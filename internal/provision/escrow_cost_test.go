// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"testing"
	"time"
)

func TestInitialEscrowReplicaFloorRequiresCurrentReviewedSinks(t *testing.T) {
	request, _ := escrowPlanFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := plan.InitialEscrowVersionReplicas(request.Now); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	for _, at := range []time.Time{{}, request.Now.Add(-time.Second), request.Now.Add(24 * time.Hour)} {
		if _, err := plan.InitialEscrowVersionReplicas(at); err == nil {
			t.Fatal("noncurrent floor accepted")
		}
	}
	for _, fault := range []string{"missing", "hash", "content"} {
		var wire planWire
		if json.Unmarshal(plan.JSON(), &wire) != nil {
			t.Fatal("fixture")
		}
		switch fault {
		case "missing":
			wire.Escrow = nil
		case "hash":
			wire.EscrowSHA256 = "invalid"
		case "content":
			wire.Escrow = json.RawMessage(`{}`)
		}
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (Plan{encoded: raw}).InitialEscrowVersionReplicas(request.Now); err == nil {
			t.Fatal("tampered escrow cost accepted", fault)
		}
	}
	request, _ = requestFixture(t)
	unsupported, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unsupported.InitialEscrowVersionReplicas(request.Now); err == nil {
		t.Fatal("unsupported escrow counted as zero")
	}
	if _, err := (Plan{}).InitialEscrowVersionReplicas(request.Now); err == nil {
		t.Fatal("empty plan counted as zero")
	}
}
