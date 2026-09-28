// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

const provisionedAddressFields = "id,name,selfLink,creationTimestamp,region,description,address,addressType,subnetwork,purpose,status,users,networkTier,ipVersion,prefixLength,network,ipv6EndpointType,labels,labelFingerprint"

type provisionedAddressReadback struct {
	provisionedAddressBody
	ID               string            `json:"id"`
	SelfLink         string            `json:"selfLink"`
	Created          time.Time         `json:"creationTimestamp"`
	Region           string            `json:"region"`
	Status           string            `json:"status"`
	Users            []string          `json:"users,omitempty"`
	Tier             string            `json:"networkTier,omitempty"`
	IPVersion        string            `json:"ipVersion,omitempty"`
	Prefix           int               `json:"prefixLength,omitempty"`
	Network          string            `json:"network,omitempty"`
	IPv6Endpoint     string            `json:"ipv6EndpointType,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	LabelFingerprint string            `json:"labelFingerprint,omitempty"`
}

func matchProvisionedAddress(raw []byte, s addressSubmission, op addressSubmissionWire) ([]byte, error) {
	var a provisionedAddressReadback
	var b provisionedAddressBody
	if decodeProviderJSON(raw, &a, false) != nil || !backupAuditExactJSON(raw, "id name selfLink creationTimestamp region description address addressType subnetwork purpose status users networkTier ipVersion prefixLength network ipv6EndpointType labels labelFingerprint") || json.Unmarshal(s.target.Body, &b) != nil {
		return nil, errAddressInsert
	}
	scope := "projects/" + s.target.Project + "/regions/" + s.target.Region
	if a.ID != s.addressID || a.Name != s.addressName || !computeSelfLinkMatches(a.SelfLink, scope+"/addresses/"+s.addressName) || !computeSelfLinkMatches(a.Region, scope) || a.Created.Before(s.dispatchedAt) || a.Created.After(op.EndTime) || a.Description != b.Description || a.Address != b.Address || a.AddressType != b.AddressType || a.Purpose != b.Purpose || (!computeSelfLinkMatches(a.Subnetwork, b.Subnetwork) && !computeSelfLinkMatches(a.Subnetwork, scope+"/subnetworks/"+s.target.SubnetID)) || a.Status != "RESERVED" || len(a.Users) != 0 || (a.Tier != "" && a.Tier != "PREMIUM") || (a.IPVersion != "" && a.IPVersion != "IPV4") || a.Prefix != 0 || a.Network != "" || a.IPv6Endpoint != "" || len(a.Labels) != 0 {
		return nil, errAddressInsert
	}
	return json.Marshal(a)
}
func (p *approvedPrivateNetwork) verifyAddressReadback(ctx context.Context, s addressSubmission, operation []byte) ([]byte, error) {
	c := p.owner.store.read
	var op addressSubmissionWire
	if json.Unmarshal(operation, &op) != nil {
		return nil, errAddressInsert
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, region: s.target.Region})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errAddressInsert
	}
	var previous []byte
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
			return nil, errAddressInsert
		}
		raw, err := c.run(ctx, "original private address", globalArguments(common, "compute", "addresses", "describe", s.addressID, "--region="+s.target.Region, "--format=json("+provisionedAddressFields+")"))
		if err != nil {
			return nil, err
		}
		p.stage = "address original reservation profile"
		current, err := matchProvisionedAddress(raw, s, op)
		if err != nil || (i > 0 && !bytes.Equal(previous, current)) {
			return nil, errAddressInsert
		}
		previous = current
	}
	p.stage = "address original dependency readback"
	dependencies, err := p.addressDependencies(ctx, p.until)
	if err != nil {
		return nil, err
	}
	final, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, common)
	if err != nil || final != common || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return nil, errAddressInsert
	}
	return json.Marshal(struct {
		Address, Dependencies json.RawMessage
		ProjectNumber         string
	}{previous, dependencies, common.projectNumber})
}
