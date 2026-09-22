// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

//go:embed subnet_insert.py
var subnetInsertProgram string
var errSubnetInsert = errors.New("subnet insertion outcome unknown; preserve original intent and investigate before retrying")

// Private transport inputs, not approval or custody. Admission must bind the
// reviewed named parent to its original numeric ID, prove current permissions
// (including networks.updatePolicy), absence and non-overlapping ranges, and
// journal intent under continuous ownership before calling the transport.
// Numeric parent selection must be provider-verified before production enablement.
type sdkSubnetInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Region    string          `json:"region"`
	RequestID string          `json:"requestId"`
	NetworkID string          `json:"networkId"`
	Body      json.RawMessage `json:"body"`
}
type provisionedSubnetBody struct {
	Description         string `json:"description,omitempty"`
	Name                string `json:"name"`
	Network             string `json:"network"`
	CIDR                string `json:"ipCidrRange"`
	PrivateGoogleAccess bool   `json:"privateIpGoogleAccess"`
	Purpose             string `json:"purpose"`
	StackType           string `json:"stackType"`
	EnableFlowLogs      bool   `json:"enableFlowLogs"`
}

func (t sdkSubnetInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !networkRegionPattern.MatchString(t.Region) || !diskInsertRequestID.MatchString(t.RequestID) || !validNetworkID(t.NetworkID) || len(t.Body) > 16<<10 {
		return false
	}
	var body provisionedSubnetBody
	if decodeProviderJSON(t.Body, &body, false) != nil {
		return false
	}
	encoded, err := json.Marshal(body)
	parent := strings.TrimPrefix(body.Network, "projects/"+t.Project+"/global/networks/")
	if err != nil || !bytes.Equal(encoded, t.Body) || !networkNamePattern.MatchString(body.Name) || !networkNamePattern.MatchString(parent) || parent == body.Network || !body.PrivateGoogleAccess || body.Purpose != "PRIVATE" || body.StackType != "IPV4_ONLY" || body.EnableFlowLogs || (body.Description != "" && !provisionedNetworkDescription.MatchString(body.Description)) {
		return false
	}
	return provisionedPrivateIPv4Prefix(body.CIDR)
}

func provisionedPrivateIPv4Prefix(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() >= 32 {
		return false
	}
	for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		private := netip.MustParsePrefix(block)
		if private.Contains(prefix.Addr()) && prefix.Bits() >= private.Bits() {
			return true
		}
	}
	return false
}
