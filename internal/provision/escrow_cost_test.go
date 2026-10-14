// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestInitialDeploymentReplicaFloorIncludesApplicationSecrets(t *testing.T) {
	for _, regions := range []int64{1, 2} {
		request, _ := requestFixtureWith(t, func(raw string) string {
			raw = strings.Replace(raw, "secretPrefix: ctrldb-staging", "secretPrefix: ctrldb-staging-escrow-", 1)
			if regions == 2 {
				raw = strings.Replace(raw, "replicationRegions: [us-central1]", "replicationRegions: [us-central1, us-east1]", 1)
			}
			return raw
		})
		request.BootImage = diskImageFixture(t, request)
		plan, err := Compile(request)
		if err != nil {
			t.Fatal(err)
		}
		// Four recovery secrets, one application CA and one application URI.
		if n, err := plan.InitialDeploymentVersionReplicas(request.Now); err != nil || n != 6*regions {
			t.Fatal("omitted secret replicas", n, err)
		}
		if n, err := plan.InitialEscrowVersionReplicas(request.Now); err != nil || n != 4*regions {
			t.Fatal("recovery-only API changed", n, err)
		}
		for _, at := range []time.Time{{}, request.Now.Add(-time.Second), request.Now.Add(24 * time.Hour)} {
			if _, err := plan.InitialDeploymentVersionReplicas(at); err == nil {
				t.Fatal("noncurrent floor accepted")
			}
		}
		var wire planWire
		if json.Unmarshal(plan.JSON(), &wire) != nil {
			t.Fatal("fixture")
		}
		wire.AccessRequests = nil
		raw, _ := json.Marshal(wire)
		if _, err := (Plan{encoded: raw}).InitialDeploymentVersionReplicas(request.Now); err == nil {
			t.Fatal("missing application requests accepted")
		}
	}
	if _, err := (Plan{}).InitialDeploymentVersionReplicas(time.Now().UTC()); err == nil {
		t.Fatal("empty plan accepted")
	}
}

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
