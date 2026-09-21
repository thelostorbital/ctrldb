// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"testing"
)

func TestNetworkPermissionReviewTargetsExactParentsAndFutureAddress(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	review, err := p.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if len(review.NetworkPermissions) != 7 || review.ApprovalReady {
		t.Fatal("missing or authorized permission review")
	}
	expected := map[string][]string{
		"network":              {"compute.networks.create"},
		"subnet":               {"compute.subnetworks.create", "compute.networks.updatePolicy"},
		"restore-subnet":       {"compute.subnetworks.create", "compute.networks.updatePolicy"},
		"router":               {"compute.routers.create", "compute.networks.updatePolicy"},
		"address":              {"compute.addresses.create", "compute.addresses.createInternal", "compute.subnetworks.use"},
		"admin-firewall":       {"compute.firewalls.create", "compute.networks.updatePolicy"},
		"application-firewall": {"compute.firewalls.create", "compute.networks.updatePolicy"},
	}
	for _, row := range review.NetworkPermissions {
		names := expected[row.ResourceID]
		if len(names) != len(row.Targets) {
			t.Fatal("wrong permission count", row)
		}
		for i, target := range row.Targets {
			if target.Permission != names[i] || target.Project != r.Configuration.Project() {
				t.Fatal("wrong permission", target)
			}
			switch target.Kind {
			case "project":
				if target.Name != r.Configuration.Project() || target.ResourceID != "project" {
					t.Fatal("wrong project scope")
				}
			case "network":
				if target.Name != r.Configuration.Network() || target.ResourceID != "network" || target.Location != "global" {
					t.Fatal("child permission substituted for network")
				}
			case "address":
				if target.Name != r.Configuration.AddressName() || target.Location != r.Configuration.Region() || target.ResourceID != "address" {
					t.Fatal("address scope changed")
				}
			case "subnetwork":
				if target.Name != r.Configuration.Subnet() || target.Location != r.Configuration.Region() {
					t.Fatal("wrong referenced subnet")
				}
			default:
				t.Fatal("unexpected identity permission", target)
			}
		}
	}
	review.NetworkPermissions[0].Targets[0].Permission = "changed"
	again, err := p.Review(r.Now)
	if err != nil || again.NetworkPermissions[0].Targets[0].Permission != "compute.networks.create" {
		t.Fatal("mutable permission projection")
	}
}
func TestOlderPlansDoNotAcquireNetworkPermissionClaims(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(p.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.NetworkRequests = nil
	wire.ApplicationFirewall = nil
	encoded := rehashNetworkPlan(t, wire)
	old, err := Parse(encoded)
	if err != nil {
		t.Fatal(err)
	}
	review, err := old.Review(r.Now)
	if err != nil || len(review.NetworkPermissions) != 0 || string(old.JSON()) != string(encoded) {
		t.Fatal("unreviewed permission requirements appeared")
	}
}

func TestNetworkPermissionReviewRefusesUnmappedRequests(t *testing.T) {
	r, _ := requestFixture(t)
	if _, err := networkPermissionRequirements(r.Configuration, []NetworkCreationRequest{{ResourceID: "foreign"}}, nil); err == nil {
		t.Fatal("unmapped request silently omitted")
	}
}
