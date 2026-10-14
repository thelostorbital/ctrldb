// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// ResourceCreationRequest is an exact reviewed insertion body, not dispatch
// authority. Dependencies require original creation receipts and revalidation.
type ResourceCreationRequest struct {
	ResourceID        string          `json:"resourceId"`
	Collection        string          `json:"collection"`
	Project           string          `json:"project"`
	Region            string          `json:"region,omitempty"`
	Zone              string          `json:"zone,omitempty"`
	DependsOn         []string        `json:"dependsOn"`
	IndirectResources []string        `json:"indirectResources,omitempty"`
	Body              json.RawMessage `json:"body"`
}

// NetworkCreationRequest preserves the existing network API and wire format.
type NetworkCreationRequest = ResourceCreationRequest

type networkInsertBody struct {
	Description           string `json:"description,omitempty"`
	Name                  string `json:"name"`
	AutoCreateSubnetworks bool   `json:"autoCreateSubnetworks"`
	RoutingConfig         struct {
		RoutingMode string `json:"routingMode"`
	} `json:"routingConfig"`
	MTU int `json:"mtu"`
}
type subnetInsertBody struct {
	Description         string `json:"description,omitempty"`
	Name                string `json:"name"`
	Network             string `json:"network"`
	CIDR                string `json:"ipCidrRange"`
	PrivateGoogleAccess bool   `json:"privateIpGoogleAccess"`
	Purpose             string `json:"purpose"`
	StackType           string `json:"stackType"`
	EnableFlowLogs      bool   `json:"enableFlowLogs"`
}
type natSubnet struct {
	Name                string   `json:"name"`
	SourceIPRangesToNAT []string `json:"sourceIpRangesToNat"`
}
type routerNAT struct {
	Name         string      `json:"name"`
	Type         string      `json:"type"`
	Tier         string      `json:"autoNetworkTier,omitempty"`
	Allocation   string      `json:"natIpAllocateOption"`
	SourceRanges string      `json:"sourceSubnetworkIpRangesToNat"`
	Subnetworks  []natSubnet `json:"subnetworks"`
	MinPorts     int         `json:"minPortsPerVm"`
	DynamicPorts bool        `json:"enableDynamicPortAllocation"`
}
type routerInsertBody struct {
	Description string      `json:"description,omitempty"`
	Name        string      `json:"name"`
	Network     string      `json:"network"`
	NATs        []routerNAT `json:"nats"`
}
type privateAddressBody struct {
	Description string `json:"description,omitempty"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	AddressType string `json:"addressType"`
	Subnetwork  string `json:"subnetwork"`
	Purpose     string `json:"purpose"`
}
type iapFirewallBody struct {
	Description           string   `json:"description,omitempty"`
	Name                  string   `json:"name"`
	Network               string   `json:"network"`
	Direction             string   `json:"direction"`
	Priority              int      `json:"priority"`
	Disabled              bool     `json:"disabled"`
	SourceRanges          []string `json:"sourceRanges"`
	TargetServiceAccounts []string `json:"targetServiceAccounts"`
	Allowed               []struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	} `json:"allowed"`
	LogConfig struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
}

type restoreSubnet struct {
	Subnet string `json:"subnet"`
	CIDR   string `json:"cidr"`
}

// The restore rehearsal's subnet lives in the PBM verification section.
func restoreSubnetSpec(c config.ProvisioningConfiguration) (restoreSubnet, error) {
	var manifest struct {
		Spec struct {
			PBM struct {
				Verification struct {
					Network restoreSubnet `json:"network"`
				} `json:"verification"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return restoreSubnet{}, rejected("network manifest projection")
	}
	return manifest.Spec.PBM.Verification.Network, nil
}

func renderNetworkRequests(c config.ProvisioningConfiguration, ownership, subnetOwnership, routerOwnership, addressOwnership, firewallOwnership string, premiumTier bool) ([]NetworkCreationRequest, error) {
	if c.Revision() == "" {
		return nil, rejected("network manifest required")
	}
	restore, err := restoreSubnetSpec(c)
	if err != nil {
		return nil, err
	}
	network := "projects/" + c.Project() + "/global/networks/" + c.Network()
	subnetPrefix := "projects/" + c.Project() + "/regions/" + c.Region() + "/subnetworks/"
	body := networkInsertBody{Name: c.Network(), Description: ownership, MTU: 1460}
	body.RoutingConfig.RoutingMode = "REGIONAL"
	firewall := iapFirewallBody{Description: firewallOwnership, Name: c.Instance() + "-iap", Network: network, Direction: "INGRESS", Priority: 1000, SourceRanges: []string{"35.235.240.0/20"}, TargetServiceAccounts: []string{c.HostServiceAccount()}}
	firewall.Allowed = append(firewall.Allowed, struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	}{"tcp", []string{"22"}})
	firewall.LogConfig.Enable = true
	router := routerInsertBody{Description: routerOwnership, Name: c.Router(), Network: network, NATs: []routerNAT{{Name: c.NAT(), Type: "PUBLIC", Allocation: "AUTO_ONLY", SourceRanges: "LIST_OF_SUBNETWORKS", Subnetworks: []natSubnet{{subnetPrefix + c.Subnet(), []string{"PRIMARY_IP_RANGE"}}, {subnetPrefix + restore.Subnet, []string{"PRIMARY_IP_RANGE"}}}, MinPorts: 64}}}
	if premiumTier {
		router.NATs[0].Tier = "PREMIUM"
	}
	specs := []struct {
		id, collection, region string
		deps, indirect         []string
		body                   any
	}{
		{"network", "networks", "", []string{}, []string{"provider-created default routes"}, body},
		{"subnet", "subnetworks", c.Region(), []string{"network"}, []string{"provider-created subnet routes"}, subnetInsertBody{Description: subnetOwnership, Name: c.Subnet(), Network: network, CIDR: c.NetworkCIDR(), PrivateGoogleAccess: true, Purpose: "PRIVATE", StackType: "IPV4_ONLY"}},
		{"restore-subnet", "subnetworks", c.Region(), []string{"network"}, []string{"provider-created subnet routes"}, subnetInsertBody{Description: subnetOwnership, Name: restore.Subnet, Network: network, CIDR: restore.CIDR, PrivateGoogleAccess: true, Purpose: "PRIVATE", StackType: "IPV4_ONLY"}},
		{"router", "routers", c.Region(), []string{"network", "subnet", "restore-subnet"}, []string{"nat", "provider-allocated NAT external addresses"}, router},
		{"address", "addresses", c.Region(), []string{"subnet"}, nil, privateAddressBody{addressOwnership, c.AddressName(), c.PrivateAddress(), "INTERNAL", subnetPrefix + c.Subnet(), "GCE_ENDPOINT"}},
		{"admin-firewall", "firewalls", "", []string{"network", "host-identity"}, nil, firewall},
	}
	requests := make([]NetworkCreationRequest, 0, len(specs))
	for _, spec := range specs {
		encoded, err := json.Marshal(spec.body)
		if err != nil {
			return nil, rejected("network request encoding")
		}
		requests = append(requests, NetworkCreationRequest{ResourceID: spec.id, Collection: spec.collection, Project: c.Project(), Region: spec.region, DependsOn: spec.deps, IndirectResources: spec.indirect, Body: encoded})
	}
	return requests, nil
}

// NetworkRequests returns only bodies actually included in the saved review.
// Older plans without these bodies must be regenerated before network creation.
func (p Plan) NetworkRequests(at time.Time) ([]NetworkCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return nil, rejected("network review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.NetworkRequests) != 6 {
		return nil, rejected("network review missing")
	}
	return wire.NetworkRequests, nil
}

// Older canonical reviews omit subnet descriptions. Reconstruct the exact
// profile they saved; adding metadata must never silently change their bytes.
// Presence on either subnet selects the current profile, so partial removal or
// a foreign marker is rejected by complete canonical reconstruction in Parse.
func reviewIncludesSubnetOwnership(requests []NetworkCreationRequest) bool {
	for _, request := range requests {
		if request.ResourceID != "subnet" && request.ResourceID != "restore-subnet" {
			continue
		}
		var body struct {
			Description string `json:"description"`
		}
		if json.Unmarshal(request.Body, &body) == nil && body.Description != "" {
			return true
		}
	}
	return false
}

// Preserve old review bytes for inspection. They cannot authorize a Premium
// estimate because their NAT tier depends on mutable project defaults.
func reviewIncludesNATTier(requests []NetworkCreationRequest) bool {
	for _, r := range requests {
		if r.ResourceID != "router" {
			continue
		}
		var body routerInsertBody
		if json.Unmarshal(r.Body, &body) == nil {
			for _, n := range body.NATs {
				if n.Tier != "" {
					return true
				}
			}
		}
	}
	return false
}

func reviewIncludesRouterOwnership(requests []NetworkCreationRequest) bool {
	for _, r := range requests {
		if r.ResourceID == "router" {
			var body routerInsertBody
			return json.Unmarshal(r.Body, &body) == nil && body.Description != ""
		}
	}
	return false
}

func reviewIncludesAddressOwnership(requests []NetworkCreationRequest) bool {
	for _, r := range requests {
		if r.ResourceID == "address" {
			var body privateAddressBody
			return json.Unmarshal(r.Body, &body) == nil && body.Description != ""
		}
	}
	return false
}

func reviewIncludesFirewallOwnership(requests []NetworkCreationRequest) bool {
	for _, r := range requests {
		if r.ResourceID == "admin-firewall" {
			var body iapFirewallBody
			return json.Unmarshal(r.Body, &body) == nil && body.Description != ""
		}
	}
	return false
}
