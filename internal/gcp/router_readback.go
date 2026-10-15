// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const provisionedRouterFields = "id,name,selfLink,creationTimestamp,region,network,description,nats,interfaces,bgpPeers,bgp,encryptedInterconnectRouter,nccGateway,md5AuthenticationKeys.name"

type provisionedRouterReadback struct {
	ID          string                     `json:"id"`
	Name        string                     `json:"name"`
	SelfLink    string                     `json:"selfLink"`
	Created     time.Time                  `json:"creationTimestamp"`
	Region      string                     `json:"region"`
	Network     string                     `json:"network"`
	Description string                     `json:"description,omitempty"`
	NATs        []json.RawMessage          `json:"nats"`
	Interfaces  []json.RawMessage          `json:"interfaces,omitempty"`
	Peers       []json.RawMessage          `json:"bgpPeers,omitempty"`
	BGP         map[string]json.RawMessage `json:"bgp,omitempty"`
	Encrypted   bool                       `json:"encryptedInterconnectRouter,omitempty"`
	NCC         string                     `json:"nccGateway,omitempty"`
	Keys        []json.RawMessage          `json:"md5AuthenticationKeys,omitempty"`
}
type natReadback struct {
	provisionedRouterNAT
	NATIPs        []string `json:"natIps,omitempty"`
	DrainIPs      []string `json:"drainNatIps,omitempty"`
	Endpoints     []string `json:"endpointTypes,omitempty"`
	Mapping       bool     `json:"enableEndpointIndependentMapping,omitempty"`
	EffectiveWait int      `json:"effectiveTcpTimeWaitTimeoutSec,omitempty"`
}

func matchProvisionedRouter(raw []byte, s routerSubmission, op routerSubmissionWire) ([]byte, error) {
	var actual provisionedRouterReadback
	var expected provisionedRouterBody
	if decodeProviderJSON(raw, &actual, false) != nil || !backupAuditExactJSON(raw, "id name selfLink creationTimestamp region network description nats interfaces bgpPeers bgp encryptedInterconnectRouter nccGateway md5AuthenticationKeys type autoNetworkTier natIpAllocateOption sourceSubnetworkIpRangesToNat subnetworks sourceIpRangesToNat minPortsPerVm enableDynamicPortAllocation natIps drainNatIps endpointTypes enableEndpointIndependentMapping effectiveTcpTimeWaitTimeoutSec") || json.Unmarshal(s.target.Body, &expected) != nil {
		return nil, errRouterInsert
	}
	scope := "projects/" + s.target.Project + "/regions/" + s.target.Region
	if actual.ID != s.routerID || actual.Name != s.routerName || !computeSelfLinkMatches(actual.SelfLink, scope+"/routers/"+s.routerName) || !computeSelfLinkMatches(actual.Region, scope) || (!computeSelfLinkMatches(actual.Network, expected.Network) && !computeSelfLinkMatches(actual.Network, "projects/"+s.target.Project+"/global/networks/"+s.target.NetworkID)) || actual.Created.Before(s.dispatchedAt) || actual.Created.After(op.EndTime) || actual.Description != expected.Description || len(actual.Interfaces) != 0 || len(actual.Peers) != 0 || len(actual.BGP) != 0 || actual.Encrypted || actual.NCC != "" || len(actual.Keys) != 0 || len(actual.NATs) != 1 {
		return nil, errRouterInsert
	}
	// The provider documents either 30s or 120s when no TIME_WAIT override
	// was requested. Keep rejecting every other effective value.
	var nat natReadback
	if decodeProviderJSON(actual.NATs[0], &nat, false) != nil || len(nat.NATIPs) != 0 || len(nat.DrainIPs) != 0 || (len(nat.Endpoints) != 0 && (len(nat.Endpoints) != 1 || nat.Endpoints[0] != "ENDPOINT_TYPE_VM")) || nat.Mapping || (nat.EffectiveWait != 0 && nat.EffectiveWait != 30 && nat.EffectiveWait != 120) || len(nat.Subnets) != 2 {
		return nil, errRouterInsert
	}
	for i := range nat.Subnets {
		name := strings.TrimPrefix(nat.Subnets[i].Name, "https://www.googleapis.com/compute/v1/")
		matched := false
		for j, want := range expected.NATs[0].Subnets {
			if name == want.Name || name == scope+"/subnetworks/"+s.target.SubnetIDs[j] {
				nat.Subnets[i].Name = want.Name
				matched = true
				break
			}
		}
		if !matched {
			return nil, errRouterInsert
		}
	}
	sort.Slice(nat.Subnets, func(i, j int) bool { return nat.Subnets[i].Name < nat.Subnets[j].Name })
	sort.Slice(expected.NATs[0].Subnets, func(i, j int) bool { return expected.NATs[0].Subnets[i].Name < expected.NATs[0].Subnets[j].Name })
	wanted, _ := json.Marshal(expected.NATs[0])
	observed, _ := json.Marshal(nat.provisionedRouterNAT)
	if !bytes.Equal(wanted, observed) {
		return nil, errRouterInsert
	}
	return json.Marshal(actual)
}

type routerNATIPMapping struct {
	IP    string `json:"natIp"`
	Usage string `json:"usage"`
	Mode  string `json:"mode"`
}
type routerNATIPInfo struct {
	Result []struct {
		Name     string               `json:"natName"`
		Mappings []routerNATIPMapping `json:"natIpInfoMappings"`
	} `json:"result"`
}

func parseRouterNATIPs(raw []byte, name string) ([]byte, error) {
	var info routerNATIPInfo
	if len(raw) > 128<<10 || decodeProviderJSON(raw, &info, false) != nil || !backupAuditExactJSON(raw, "result natName natIpInfoMappings natIp usage mode") || len(info.Result) != 1 || info.Result[0].Name != name {
		return nil, errRouterInsert
	}
	seen := map[string]bool{}
	for _, m := range info.Result[0].Mappings {
		ip, err := netip.ParseAddr(m.IP)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.String() != m.IP || seen[m.IP] || m.Mode != "AUTO" || (m.Usage != "IN_USE" && m.Usage != "UNUSED") {
			return nil, errRouterInsert
		}
		seen[m.IP] = true
	}
	sort.Slice(info.Result[0].Mappings, func(i, j int) bool { return info.Result[0].Mappings[i].IP < info.Result[0].Mappings[j].IP })
	return json.Marshal(info)
}
func (p *approvedPrivateNetwork) verifyRouterReadbackUncached(ctx context.Context, s routerSubmission, operation []byte) ([]byte, error) {
	p.stage = "router dependency operation decode"
	c := p.owner.store.read
	var op routerSubmissionWire
	var body provisionedRouterBody
	if json.Unmarshal(operation, &op) != nil || json.Unmarshal(s.target.Body, &body) != nil {
		return nil, errRouterInsert
	}
	p.stage = "router dependency identity"
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, region: s.target.Region})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errRouterInsert
	}
	var router, ips []byte
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
			return nil, errRouterInsert
		}
		p.stage = "router dependency numeric read"
		raw, err := c.run(ctx, "router original readback", globalArguments(common, "compute", "routers", "describe", s.routerID, "--region="+s.target.Region, "--format=json("+provisionedRouterFields+")"))
		if err != nil {
			return nil, err
		}
		p.stage = "router dependency profile"
		current, err := matchProvisionedRouter(raw, s, op)
		if err != nil || (i > 0 && !bytes.Equal(router, current)) {
			return nil, errRouterInsert
		}
		router = current
		p.stage = "router dependency NAT inventory"
		// Nested field projection can discard a NAT entry before it has any IPs.
		// Read the full response; parseRouterNATIPs rejects unknown fields.
		raw, err = c.run(ctx, "router NAT allocation inventory", globalArguments(common, "compute", "routers", "get-nat-ip-info", s.routerID, "--region="+s.target.Region, "--format=json"))
		if err != nil {
			return nil, err
		}
		p.stage = "router dependency NAT profile"
		current, err = parseRouterNATIPs(raw, body.NATs[0].Name)
		if err != nil || (i > 0 && !bytes.Equal(ips, current)) {
			return nil, errRouterInsert
		}
		ips = current
	}
	dependencies, err := p.routerDependencies(ctx, p.until)
	if err != nil {
		return nil, err
	}
	p.stage = "router dependency final identity"
	final, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, common)
	if err != nil {
		p.stage += ": read failed"
		if ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
		return nil, errRouterInsert
	}
	if final != common {
		p.stage += ": identity changed"
		return nil, errRouterInsert
	}
	if ctx.Err() != nil {
		p.stage += ": observation context ended"
		return nil, errRouterInsert
	}
	if !c.clock().UTC().Before(p.until) {
		p.stage += ": preparation expired"
		return nil, errRouterInsert
	}
	return json.Marshal(struct {
		Router, NATIPs, Dependencies json.RawMessage
		ProjectNumber                string
	}{router, ips, dependencies, common.projectNumber})
}
