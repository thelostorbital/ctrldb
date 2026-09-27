// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
)

//go:embed router_insert.py
var routerInsertProgram string
var errRouterInsert = errors.New("router/NAT operation incomplete; preserve original records and investigate before retrying")

type sdkRouterInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Region    string          `json:"region"`
	RequestID string          `json:"requestId"`
	NetworkID string          `json:"networkId"`
	SubnetIDs []string        `json:"subnetIds"`
	Body      json.RawMessage `json:"body"`
}
type provisionedNATSubnet struct {
	Name   string   `json:"name"`
	Ranges []string `json:"sourceIpRangesToNat"`
}
type provisionedRouterNAT struct {
	Name         string                 `json:"name"`
	Type         string                 `json:"type"`
	Tier         string                 `json:"autoNetworkTier"`
	Allocation   string                 `json:"natIpAllocateOption"`
	SourceRanges string                 `json:"sourceSubnetworkIpRangesToNat"`
	Subnets      []provisionedNATSubnet `json:"subnetworks"`
	MinPorts     int                    `json:"minPortsPerVm"`
	Dynamic      bool                   `json:"enableDynamicPortAllocation"`
}
type provisionedRouterBody struct {
	Description string                 `json:"description,omitempty"`
	Name        string                 `json:"name"`
	Network     string                 `json:"network"`
	NATs        []provisionedRouterNAT `json:"nats"`
}

func (t sdkRouterInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !networkRegionPattern.MatchString(t.Region) || !diskInsertRequestID.MatchString(t.RequestID) || !validNetworkID(t.NetworkID) || len(t.SubnetIDs) != 2 || !validNetworkID(t.SubnetIDs[0]) || !validNetworkID(t.SubnetIDs[1]) || t.SubnetIDs[0] == t.SubnetIDs[1] || len(t.Body) > 16<<10 {
		return false
	}
	var body provisionedRouterBody
	if decodeProviderJSON(t.Body, &body, false) != nil {
		return false
	}
	raw, err := json.Marshal(body)
	network := strings.TrimPrefix(body.Network, "projects/"+t.Project+"/global/networks/")
	if err != nil || !bytes.Equal(raw, t.Body) || !networkNamePattern.MatchString(body.Name) || network == body.Network || !networkNamePattern.MatchString(network) || len(body.NATs) != 1 || !provisionedNetworkDescription.MatchString(body.Description) {
		return false
	}
	n := body.NATs[0]
	if !networkNamePattern.MatchString(n.Name) || n.Type != "PUBLIC" || n.Tier != "PREMIUM" || n.Allocation != "AUTO_ONLY" || n.SourceRanges != "LIST_OF_SUBNETWORKS" || n.MinPorts != 64 || n.Dynamic || len(n.Subnets) != 2 {
		return false
	}
	for _, subnet := range n.Subnets {
		name := strings.TrimPrefix(subnet.Name, "projects/"+t.Project+"/regions/"+t.Region+"/subnetworks/")
		if name == subnet.Name || !networkNamePattern.MatchString(name) || len(subnet.Ranges) != 1 || subnet.Ranges[0] != "PRIMARY_IP_RANGE" {
			return false
		}
	}
	return n.Subnets[0].Name != n.Subnets[1].Name
}
