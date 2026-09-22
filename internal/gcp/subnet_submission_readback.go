// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

const submittedSubnetFields = "id,name,selfLink,region,network,creationTimestamp,description,ipCidrRange,privateIpGoogleAccess,purpose,stackType,enableFlowLogs,logConfig.enable,secondaryIpRanges,privateIpv6GoogleAccess,ipv6CidrRange,internalIpv6Prefix,externalIpv6Prefix,ipv6AccessType,reservedInternalRange,allowSubnetCidrRoutesOverlap"
const submittedSubnetParentFields = "id,name,selfLink,creationTimestamp"

type subnetSubmissionReadback struct {
	operation, subnet, parent []byte
	route                     NetworkRouteEvidence
	projectNumber             string
	observedAt, validUntil    time.Time
}
type submittedSubnetWire struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	SelfLink            string    `json:"selfLink"`
	Region              string    `json:"region"`
	Network             string    `json:"network"`
	Created             time.Time `json:"creationTimestamp"`
	Description         string    `json:"description,omitempty"`
	CIDR                string    `json:"ipCidrRange"`
	PrivateGoogleAccess *bool     `json:"privateIpGoogleAccess"`
	Purpose             string    `json:"purpose"`
	StackType           string    `json:"stackType"`
	FlowLogs            *bool     `json:"enableFlowLogs,omitempty"`
	LogConfig           struct {
		Enable bool `json:"enable,omitempty"`
	} `json:"logConfig,omitempty"`
	Secondary     []json.RawMessage `json:"secondaryIpRanges,omitempty"`
	PrivateIPv6   string            `json:"privateIpv6GoogleAccess,omitempty"`
	IPv6CIDR      string            `json:"ipv6CidrRange,omitempty"`
	InternalIPv6  string            `json:"internalIpv6Prefix,omitempty"`
	ExternalIPv6  string            `json:"externalIpv6Prefix,omitempty"`
	IPv6Access    string            `json:"ipv6AccessType,omitempty"`
	ReservedRange string            `json:"reservedInternalRange,omitempty"`
	Overlap       bool              `json:"allowSubnetCidrRoutesOverlap,omitempty"`
}

func matchSubmittedSubnet(raw []byte, s subnetSubmission, op subnetSubmissionWire) ([]byte, error) {
	var expected provisionedSubnetBody
	var w submittedSubnetWire
	if json.Unmarshal(s.target.Body, &expected) != nil || decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "id name selfLink region network creationTimestamp description ipCidrRange privateIpGoogleAccess purpose stackType enableFlowLogs logConfig enable secondaryIpRanges privateIpv6GoogleAccess ipv6CidrRange internalIpv6Prefix externalIpv6Prefix ipv6AccessType reservedInternalRange allowSubnetCidrRoutesOverlap") {
		return nil, errSubnetInsert
	}
	scope := "projects/" + s.target.Project + "/regions/" + s.target.Region
	parentID := "projects/" + s.target.Project + "/global/networks/" + s.target.NetworkID
	if w.ID != s.subnetID || w.Name != s.subnetName || !computeSelfLinkMatches(w.SelfLink, scope+"/subnetworks/"+s.subnetName) || !computeSelfLinkMatches(w.Region, scope) || (!computeSelfLinkMatches(w.Network, expected.Network) && !computeSelfLinkMatches(w.Network, parentID)) || w.Created.IsZero() || w.Created.Before(s.dispatchedAt) || w.Created.After(op.EndTime) || w.Description != expected.Description || w.CIDR != expected.CIDR || w.PrivateGoogleAccess == nil || !*w.PrivateGoogleAccess || w.Purpose != expected.Purpose || w.StackType != expected.StackType || (w.FlowLogs != nil && *w.FlowLogs) || w.LogConfig.Enable || len(w.Secondary) != 0 || (w.PrivateIPv6 != "" && w.PrivateIPv6 != "DISABLE_GOOGLE_ACCESS") || w.IPv6CIDR != "" || w.InternalIPv6 != "" || w.ExternalIPv6 != "" || w.IPv6Access != "" || w.ReservedRange != "" || w.Overlap {
		return nil, errSubnetInsert
	}
	return json.Marshal(w)
}
func matchSubmittedSubnetParent(raw []byte, s subnetSubmission) ([]byte, error) {
	return matchSubnetParent(raw, s.target, s.dispatchedAt)
}

func matchSubnetParent(raw []byte, target sdkSubnetInsertTarget, before time.Time) ([]byte, error) {
	var expected provisionedSubnetBody
	var w struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		SelfLink string    `json:"selfLink"`
		Created  time.Time `json:"creationTimestamp"`
	}
	if json.Unmarshal(target.Body, &expected) != nil || decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "id name selfLink creationTimestamp") {
		return nil, errSubnetInsert
	}
	name := strings.TrimPrefix(expected.Network, "projects/"+target.Project+"/global/networks/")
	if w.ID != target.NetworkID || w.Name != name || !computeSelfLinkMatches(w.SelfLink, expected.Network) || w.Created.IsZero() || w.Created.After(before) {
		return nil, errSubnetInsert
	}
	return json.Marshal(w)
}

// observeSubmittedSubnet verifies only original operation completion, declared
// subnet fields and attachment to the numeric parent used by insertion. Parent
// policy, ownership and cleanup remain separate requirements. Routes must preserve
// the independently captured pre-dispatch baseline; this is not creation custody.
// It does not search for a replacement operation, poll, retry or mutate.
func (c *ReadClient) observeSubmittedSubnet(ctx context.Context, s subnetSubmission, baseline submittedSubnetRouteBaseline) (subnetSubmissionReadback, error) {
	var result subnetSubmissionReadback
	fail := func() (subnetSubmissionReadback, error) {
		result.observedAt = time.Time{}
		result.validUntil = time.Time{}
		return result, &ReadError{kind: ReadFailureIdentity, source: "submitted subnet readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	original, err := parseSubnetSubmission(s.response, s.target, s.dispatchedAt, s.receivedAt)
	if err != nil || original.operationID != s.operationID || original.operationName != s.operationName || original.subnetID != s.subnetID || original.subnetName != s.subnetName {
		return fail()
	}
	s = original
	if !baseline.validFor(s) {
		return fail()
	}
	var originalWire subnetSubmissionWire
	if json.Unmarshal(s.response, &originalWire) != nil {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() || started.Before(s.receivedAt) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	previous := started
	fresh := func() bool {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return false
		}
		previous = now
		return true
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project, region: s.target.Region})
	if err != nil || common.projectNumber != baseline.projectNumber || !fresh() {
		return fail()
	}
	operationArgs := globalArguments(common, "compute", "operations", "describe", s.operationName, "--region="+s.target.Region, "--format=json("+submittedNetworkOperationFields+",region)")
	readOperation := func() ([]byte, subnetSubmissionWire, error) {
		raw, err := c.run(ctx, "submitted subnet operation", operationArgs)
		if err != nil || !fresh() {
			return nil, subnetSubmissionWire{}, errSubnetInsert
		}
		parsed, err := parseSubnetSubmission(raw, s.target, s.dispatchedAt, previous)
		if err != nil || parsed.operationID != s.operationID || parsed.operationName != s.operationName || parsed.subnetID != s.subnetID {
			return nil, subnetSubmissionWire{}, errSubnetInsert
		}
		var w subnetSubmissionWire
		if json.Unmarshal(raw, &w) != nil || w.Status != "DONE" || !w.InsertTime.Equal(originalWire.InsertTime) || (!originalWire.StartTime.IsZero() && !w.StartTime.Equal(originalWire.StartTime)) || (!originalWire.EndTime.IsZero() && !w.EndTime.Equal(originalWire.EndTime)) {
			return nil, w, errSubnetInsert
		}
		encoded, err := json.Marshal(w)
		return encoded, w, err
	}
	op, wire, err := readOperation()
	if err != nil {
		return fail()
	}
	result.operation = bytes.Clone(op)
	parentArgs := globalArguments(common, "compute", "networks", "describe", s.target.NetworkID, "--format=json("+submittedSubnetParentFields+")")
	subnetArgs := globalArguments(common, "compute", "networks", "subnets", "describe", s.subnetID, "--region="+s.target.Region, "--format=json("+submittedSubnetFields+")")
	for i := 0; i < 3; i++ {
		raw, err := c.run(ctx, "submitted subnet parent", parentArgs)
		if err != nil || !fresh() {
			return fail()
		}
		parent, err := matchSubmittedSubnetParent(raw, s)
		if err != nil || !bytes.Equal(parent, baseline.parent) || (i > 0 && !bytes.Equal(parent, result.parent)) {
			return fail()
		}
		result.parent = bytes.Clone(parent)
		if i == 2 {
			break
		}
		raw, err = c.run(ctx, "submitted subnet identity", subnetArgs)
		if err != nil || !fresh() {
			return fail()
		}
		subnet, err := matchSubmittedSubnet(raw, s, wire)
		if err != nil || (i > 0 && !bytes.Equal(subnet, result.subnet)) {
			return fail()
		}
		result.subnet = bytes.Clone(subnet)
		raw, err = c.run(ctx, "submitted subnet routes", submittedSubnetRouteArguments(common, s.target))
		if err != nil || !fresh() {
			return fail()
		}
		route, err := parseSubnetRouteDelta(raw, baseline.routes, s.target, s.dispatchedAt, wire.EndTime)
		if err != nil || (i > 0 && route != result.route) {
			return fail()
		}
		result.route = route
	}
	after, _, err := readOperation()
	if err != nil || !bytes.Equal(after, op) {
		return fail()
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	result.projectNumber = common.projectNumber
	result.observedAt = started
	result.validUntil = until
	return result, nil
}
