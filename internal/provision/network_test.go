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

func TestNetworkReviewPrivateScopeAndExactDependencies(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := p.NetworkRequests(r.Now)
	if err != nil || len(requests) != 6 {
		t.Fatal(err)
	}
	byID := map[string]NetworkCreationRequest{}
	for _, request := range requests {
		byID[request.ResourceID] = request
		if request.Project != r.Configuration.Project() {
			t.Fatal("project changed")
		}
	}
	var network networkInsertBody
	if json.Unmarshal(byID["network"].Body, &network) != nil || network.AutoCreateSubnetworks || network.RoutingConfig.RoutingMode != "REGIONAL" {
		t.Fatal("network defaults widened")
	}
	for _, id := range []string{"subnet", "restore-subnet"} {
		var subnet subnetInsertBody
		if json.Unmarshal(byID[id].Body, &subnet) != nil || subnet.Description == "" || subnet.Description != network.Description || !subnet.PrivateGoogleAccess || subnet.StackType != "IPV4_ONLY" || subnet.Purpose != "PRIVATE" || subnet.EnableFlowLogs {
			t.Fatal("unexpected subnet")
		}
	}
	var router routerInsertBody
	if err := json.Unmarshal(byID["router"].Body, &router); err != nil {
		t.Fatal(err)
	}
	if router.Description == "" || router.Description != network.Description || len(router.NATs) != 1 || len(router.NATs[0].Subnetworks) != 2 || router.NATs[0].SourceRanges != "LIST_OF_SUBNETWORKS" || router.NATs[0].Allocation != "AUTO_ONLY" || router.NATs[0].Type != "PUBLIC" || router.NATs[0].MinPorts != 64 || router.NATs[0].DynamicPorts {
		t.Fatal("NAT scope widened")
	}
	for _, subnet := range router.NATs[0].Subnetworks {
		if len(subnet.SourceIPRangesToNAT) != 1 || subnet.SourceIPRangesToNAT[0] != "PRIMARY_IP_RANGE" {
			t.Fatal("secondary NAT ranges admitted")
		}
	}
	var firewall iapFirewallBody
	if err := json.Unmarshal(byID["admin-firewall"].Body, &firewall); err != nil {
		t.Fatal(err)
	}
	if firewall.Direction != "INGRESS" || firewall.Disabled || len(firewall.SourceRanges) != 1 || firewall.SourceRanges[0] != "35.235.240.0/20" || len(firewall.TargetServiceAccounts) != 1 || firewall.TargetServiceAccounts[0] != r.Configuration.HostServiceAccount() || len(firewall.Allowed) != 1 || firewall.Allowed[0].Protocol != "tcp" || len(firewall.Allowed[0].Ports) != 1 || firewall.Allowed[0].Ports[0] != "22" || !firewall.LogConfig.Enable {
		t.Fatal("IAP firewall widened")
	}
	var address privateAddressBody
	if json.Unmarshal(byID["address"].Body, &address) != nil || address.AddressType != "INTERNAL" || address.Address != r.Configuration.PrivateAddress() {
		t.Fatal("address not private")
	}
	if len(byID["router"].IndirectResources) != 2 || len(byID["network"].IndirectResources) == 0 || len(byID["subnet"].IndirectResources) == 0 {
		t.Fatal("indirect resources omitted")
	}
	requests[0].Body[0] = 0
	requests[0].DependsOn = append(requests[0].DependsOn, "foreign")
	again, err := p.NetworkRequests(r.Now)
	if err != nil || !json.Valid(again[0].Body) || len(again[0].DependsOn) != 0 {
		t.Fatal("aliased review")
	}
	if _, err := p.NetworkRequests(r.Now.Add(time.Hour)); err == nil {
		t.Fatal("expired review accepted")
	}
}

func rehashNetworkPlan(t *testing.T, wire planWire) []byte {
	t.Helper()
	wire.DocumentSHA256 = ""
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	wire.DocumentSHA256 = hex.EncodeToString(hash[:])
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestNetworkReviewRejectsRehashedChangesAndPreservesOlderPlans(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(p.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.NetworkRequests[0].Body = json.RawMessage(`{"name":"foreign","autoCreateSubnetworks":true}`)
	if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
		t.Fatal("rehashed network change accepted")
	}
	if err := json.Unmarshal(p.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.IdentityRequests = nil
	wire.NetworkRequests = nil
	wire.NetworkOwnership = ""
	old := rehashNetworkPlan(t, wire)
	parsed, err := Parse(old)
	if err != nil || string(parsed.JSON()) != string(old) {
		t.Fatal("old plan bytes changed", err)
	}
	if _, err := parsed.NetworkRequests(r.Now); err == nil {
		t.Fatal("old plan gained unreviewed requests")
	}
}

func TestNetworkReviewOwnershipIsBoundAndLegacyReadable(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	var body networkInsertBody
	if json.Unmarshal(wire.NetworkRequests[0].Body, &body) != nil || body.Description == "" || body.Description != wire.NetworkOwnership {
		t.Fatal("ownership not in exact body")
	}
	if _, err := Parse(p.JSON()); err != nil {
		t.Fatal(err)
	}
	original := wire.NetworkOwnership
	wire.NetworkOwnership = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
	body.Description = wire.NetworkOwnership
	wire.NetworkRequests[0].Body, _ = json.Marshal(body)
	if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
		t.Fatal("rehashed foreign ownership admitted")
	}
	wire.NetworkOwnership = ""
	wire.IdentityRequests = nil
	for i := range wire.NetworkRequests {
		if wire.NetworkRequests[i].ResourceID == "admin-firewall" {
			var firewall iapFirewallBody
			if json.Unmarshal(wire.NetworkRequests[i].Body, &firewall) != nil {
				t.Fatal("firewall")
			}
			firewall.Description = ""
			wire.NetworkRequests[i].Body, _ = json.Marshal(firewall)
		}
		if wire.NetworkRequests[i].ResourceID == "address" {
			var address privateAddressBody
			if json.Unmarshal(wire.NetworkRequests[i].Body, &address) != nil {
				t.Fatal("address")
			}
			address.Description = ""
			wire.NetworkRequests[i].Body, _ = json.Marshal(address)
		}
		if wire.NetworkRequests[i].ResourceID == "router" {
			var router routerInsertBody
			if json.Unmarshal(wire.NetworkRequests[i].Body, &router) != nil {
				t.Fatal("router")
			}
			router.Description = ""
			wire.NetworkRequests[i].Body, _ = json.Marshal(router)
		}
		if wire.NetworkRequests[i].Collection == "subnetworks" {
			var subnet subnetInsertBody
			if err := json.Unmarshal(wire.NetworkRequests[i].Body, &subnet); err != nil {
				t.Fatal(err)
			}
			subnet.Description = ""
			wire.NetworkRequests[i].Body, _ = json.Marshal(subnet)
		}
	}
	body.Description = ""
	wire.NetworkRequests[0].Body, _ = json.Marshal(body)
	old := rehashNetworkPlan(t, wire)
	if parsed, err := Parse(old); err != nil || string(parsed.JSON()) != string(old) {
		t.Fatal("legacy review changed", err)
	}
	r.Now = r.Now.Add(time.Second)
	next, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(next.JSON(), &wire) != nil || wire.NetworkOwnership == original {
		t.Fatal("distinct review reused ownership marker")
	}
}

func TestSubnetReviewOwnershipRejectsRehashedDriftAndPreservesPreviousProfile(t *testing.T) {
	r, _ := requestFixture(t)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"main removed", "restore removed", "foreign marker", "foreign markers with network", "network marker missing"} {
		t.Run(fault, func(t *testing.T) {
			var wire planWire
			if json.Unmarshal(plan.JSON(), &wire) != nil {
				t.Fatal("fixture")
			}
			for i := range wire.NetworkRequests {
				request := &wire.NetworkRequests[i]
				if request.Collection != "subnetworks" {
					continue
				}
				var subnet subnetInsertBody
				if json.Unmarshal(request.Body, &subnet) != nil {
					t.Fatal("subnet fixture")
				}
				switch fault {
				case "main removed":
					if request.ResourceID == "subnet" {
						subnet.Description = ""
					}
				case "restore removed":
					if request.ResourceID == "restore-subnet" {
						subnet.Description = ""
					}
				case "foreign marker", "foreign markers with network":
					subnet.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
				}
				request.Body, _ = json.Marshal(subnet)
			}
			if fault == "network marker missing" {
				wire.NetworkOwnership = ""
			}
			if fault == "foreign markers with network" {
				wire.NetworkOwnership = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
				var network networkInsertBody
				if json.Unmarshal(wire.NetworkRequests[0].Body, &network) != nil {
					t.Fatal("network fixture")
				}
				network.Description = wire.NetworkOwnership
				wire.NetworkRequests[0].Body, _ = json.Marshal(network)
			}
			if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
				t.Fatal("rehashed subnet metadata drift accepted")
			}
		})
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	for i := range wire.NetworkRequests {
		if wire.NetworkRequests[i].Collection != "subnetworks" {
			continue
		}
		var body subnetInsertBody
		if json.Unmarshal(wire.NetworkRequests[i].Body, &body) != nil {
			t.Fatal("subnet fixture")
		}
		body.Description = ""
		wire.NetworkRequests[i].Body, _ = json.Marshal(body)
	}
	old := rehashNetworkPlan(t, wire)
	parsed, err := Parse(old)
	if err != nil || string(parsed.JSON()) != string(old) {
		t.Fatal("previous network-only marker profile changed", err)
	}
	requests, err := parsed.NetworkRequests(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if reviewIncludesSubnetOwnership(requests) {
		t.Fatal("old review gained unreviewed subnet descriptions")
	}
}

func TestNetworkReviewPinsPremiumTierAndPreservesLegacyInspection(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err = json.Unmarshal(p.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	found := false
	for i, request := range wire.NetworkRequests {
		if request.ResourceID != "router" {
			continue
		}
		found = true
		var body routerInsertBody
		if err = json.Unmarshal(request.Body, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.NATs) != 1 || body.NATs[0].Tier != "PREMIUM" {
			t.Fatal("new plan depends on project tier")
		}
		body.NATs[0].Tier = "STANDARD"
		wire.NetworkRequests[i].Body, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Parse(rehashNetworkPlan(t, wire)); err == nil {
			t.Fatal("rehashed tier drift accepted")
		}
		body.NATs[0].Tier = ""
		wire.NetworkRequests[i].Body, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("missing router")
	}
	legacy := rehashNetworkPlan(t, wire)
	parsed, err := Parse(legacy)
	if err != nil || string(parsed.JSON()) != string(legacy) {
		t.Fatal("legacy review cannot be inspected unchanged", err)
	}
	requests, err := parsed.NetworkRequests(r.Now)
	if err != nil || reviewIncludesNATTier(requests) {
		t.Fatal("legacy review gained tier", err)
	}
}

func TestRouterOwnershipPreservesLegacyReadWithoutAddingAuthority(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	for i := range wire.NetworkRequests {
		if wire.NetworkRequests[i].ResourceID == "router" {
			var body routerInsertBody
			if json.Unmarshal(wire.NetworkRequests[i].Body, &body) != nil {
				t.Fatal("router")
			}
			body.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
			wire.NetworkRequests[i].Body, _ = json.Marshal(body)
			if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
				t.Fatal("foreign marker accepted")
			}
			body.Description = ""
			wire.NetworkRequests[i].Body, _ = json.Marshal(body)
		}
	}
	legacy := rehashNetworkPlan(t, wire)
	parsed, err := Parse(legacy)
	if err != nil || string(parsed.JSON()) != string(legacy) {
		t.Fatal("legacy changed", err)
	}
	requests, err := parsed.NetworkRequests(r.Now)
	if err != nil || reviewIncludesRouterOwnership(requests) {
		t.Fatal("unreviewed ownership added", err)
	}
}

func TestAddressOwnershipLegacyReview(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("plan")
	}
	for i, request := range wire.NetworkRequests {
		if request.ResourceID != "address" {
			continue
		}
		var body privateAddressBody
		if json.Unmarshal(request.Body, &body) != nil || body.Description != wire.NetworkOwnership || body.Description == "" {
			t.Fatal("address marker")
		}
		body.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
		wire.NetworkRequests[i].Body, _ = json.Marshal(body)
		if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
			t.Fatal("foreign marker")
		}
		body.Description = ""
		wire.NetworkRequests[i].Body, _ = json.Marshal(body)
		old := rehashNetworkPlan(t, wire)
		parsed, err := Parse(old)
		if err != nil || string(parsed.JSON()) != string(old) {
			t.Fatal("legacy review changed", err)
		}
		return
	}
	t.Fatal("address request missing")
}

func TestAdministrativeFirewallOwnershipAndLegacyReview(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	var body iapFirewallBody
	index := 5
	if json.Unmarshal(wire.NetworkRequests[index].Body, &body) != nil || body.Description == "" || body.Description != wire.NetworkOwnership {
		t.Fatal("missing reviewed ownership")
	}
	body.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
	wire.NetworkRequests[index].Body, _ = json.Marshal(body)
	if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
		t.Fatal("rehashed foreign marker")
	}
	body.Description = ""
	wire.NetworkRequests[index].Body, _ = json.Marshal(body)
	old := rehashNetworkPlan(t, wire)
	parsed, err := Parse(old)
	if err != nil || string(parsed.JSON()) != string(old) {
		t.Fatal("legacy firewall review changed", err)
	}
}
