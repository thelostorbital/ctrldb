// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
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
		imported, err := Parse(plan.JSON())
		if err != nil {
			t.Fatal(err)
		}
		if n, err := imported.InitialEscrowVersionReplicas(request.Now); err != nil || n != 4*regions {
			t.Fatal("imported recovery replica count changed", n, err)
		}
		review, err := imported.Review(request.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := imported.InitialEscrowVersionReplicas(review.ExpiresAt); err == nil {
			t.Fatal("prior successful projection extended imported plan")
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
	for _, fault := range []string{"missing", "hash", "content", "secret-count", "replica-count"} {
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
		case "secret-count", "replica-count":
			var escrow map[string]json.RawMessage
			if json.Unmarshal(wire.Escrow, &escrow) != nil {
				t.Fatal("escrow fixture")
			}
			if fault == "secret-count" {
				escrow["secrets"] = json.RawMessage(`[]`)
			} else {
				escrow["replicationRegions"] = json.RawMessage(`["us-central1","us-east1"]`)
			}
			wire.Escrow, err = json.Marshal(escrow)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(wire.Escrow)
			wire.EscrowSHA256 = hex.EncodeToString(digest[:])
		}
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (Plan{encoded: raw}).InitialEscrowVersionReplicas(request.Now); err == nil {
			t.Fatal("tampered escrow cost accepted", fault)
		}
		changed := plan
		changed.encoded = raw
		if _, err := changed.InitialEscrowVersionReplicas(request.Now); err == nil {
			t.Fatal("original seal accepted changed escrow", fault)
		}
		if _, err := Parse(rehashReview(t, wire)); err == nil {
			t.Fatal("rehashing changed escrow bypassed manifest binding", fault)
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
