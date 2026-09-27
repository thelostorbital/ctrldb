// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"testing"
)

func TestNetworkPermissionReviewTargetsExactParentsAndFutureResources(t *testing.T) {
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
	requests, err := p.NetworkRequests(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	application, err := p.ApplicationFirewallRequest(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	requests = append(requests, application)
	namesByID := map[string]string{}
	locationsByID := map[string]string{}
	for _, request := range requests {
		var body struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(request.Body, &body) != nil {
			t.Fatal("fixture")
		}
		namesByID[request.ResourceID] = body.Name
		locationsByID[request.ResourceID] = request.Region
		if request.Region == "" {
			locationsByID[request.ResourceID] = "global"
		}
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
		if row.Targets[0].Kind == "project" || row.Targets[0].ResourceID != row.ResourceID {
			t.Fatal("creation target substituted with parent project or sibling")
		}
		if row.Targets[0].Name != namesByID[row.ResourceID] || row.Targets[0].Location != locationsByID[row.ResourceID] {
			t.Fatal("saved future name lost")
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
				if target.Location != r.Configuration.Region() || target.Name == "" || (target.ResourceID != "restore-subnet" && target.Name != r.Configuration.Subnet()) {
					t.Fatal("wrong referenced subnet")
				}
			case "router", "firewall":
				if target.Name == "" || target.ResourceID != row.ResourceID {
					t.Fatal("wrong future child")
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
	wire.IdentityRequests = nil
	wire.NetworkRequests = nil
	wire.NetworkOwnership = ""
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
	if _, err := networkPermissionRequirements(r.Configuration, []NetworkCreationRequest{{ResourceID: "foreign", Body: json.RawMessage(`{"name":"foreign"}`)}}, nil); err == nil {
		t.Fatal("unmapped request silently omitted")
	}
}

func TestNetworkPermissionReviewRequiresSavedCreationName(t *testing.T) {
	r, _ := requestFixture(t)
	for _, body := range []json.RawMessage{nil, []byte(`null`), []byte(`{}`), []byte(`{"name":7}`)} {
		if _, err := networkPermissionRequirements(r.Configuration, []NetworkCreationRequest{{ResourceID: "network", Body: body}}, nil); err == nil {
			t.Fatal("missing or malformed creation name accepted")
		}
	}
}
