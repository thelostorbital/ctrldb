// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"time"
)

const submittedNetworkOperationFields = "id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error,clientOperationId,httpErrorStatusCode,httpErrorMessage,kind,progress,startTime"
const submittedNetworkFields = "id,name,selfLink,description,creationTimestamp,autoCreateSubnetworks,routingConfig.routingMode,mtu,subnetworks,peerings,IPv4Range,firewallPolicy"

type networkSubmissionReadback struct {
	operation, network     []byte
	routes                 []NetworkRouteEvidence
	projectNumber          string
	observedAt, validUntil time.Time
}
type submittedNetworkWire struct {
	Description string    `json:"description,omitempty"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	SelfLink    string    `json:"selfLink"`
	Created     time.Time `json:"creationTimestamp"`
	Auto        *bool     `json:"autoCreateSubnetworks"`
	Routing     struct {
		Mode string `json:"routingMode"`
	} `json:"routingConfig"`
	MTU            *int              `json:"mtu,omitempty"`
	Subnets        []string          `json:"subnetworks,omitempty"`
	Peerings       []json.RawMessage `json:"peerings,omitempty"`
	IPv4Range      string            `json:"IPv4Range,omitempty"`
	FirewallPolicy string            `json:"firewallPolicy,omitempty"`
}

func matchSubmittedNetwork(raw []byte, s networkSubmission, op networkSubmissionWire) ([]byte, error) {
	return matchSubmittedNetworkAttachments(raw, s, op, nil)
}

// Expected attachment paths must come from verified original child receipts.
func matchSubmittedNetworkAttachments(raw []byte, s networkSubmission, op networkSubmissionWire, attachments []string) ([]byte, error) {
	var expected provisionedNetworkBody
	if json.Unmarshal(s.target.Body, &expected) != nil {
		return nil, errNetworkInsert
	}
	var w submittedNetworkWire
	if decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "id name selfLink description creationTimestamp autoCreateSubnetworks routingConfig routingMode mtu subnetworks peerings IPv4Range firewallPolicy") {
		return nil, errNetworkInsert
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, errNetworkInsert
	}
	for _, v := range fields {
		if bytes.Equal(v, []byte("null")) {
			return nil, errNetworkInsert
		}
	}
	// GCP can stamp the resource before operation.insertTime. The original
	// dispatch bounds creation; UUID, operation and target IDs still bind it.
	if w.Description != expected.Description || w.ID != s.networkID || w.Name != s.networkName || !computeSelfLinkMatches(w.SelfLink, "projects/"+s.target.Project+"/global/networks/"+s.networkName) || w.Created.IsZero() || w.Created.Before(s.dispatchedAt) || w.Created.After(op.EndTime) || w.Auto == nil || *w.Auto || w.Routing.Mode != "REGIONAL" || len(w.Subnets) != len(attachments) || len(w.Peerings) != 0 || w.IPv4Range != "" || w.FirewallPolicy != "" {
		return nil, errNetworkInsert
	}
	// The provider lists subnetworks in no fixed order (live: newest first).
	// Each expected subnet must appear exactly once; the receipt keeps them
	// sorted so later readbacks compare equal whatever order they return.
	matched := make([]bool, len(w.Subnets))
	for _, path := range attachments {
		found := false
		for j, subnet := range w.Subnets {
			if !matched[j] && computeSelfLinkMatches(subnet, path) {
				matched[j], found = true, true
				break
			}
		}
		if !found {
			return nil, errNetworkInsert
		}
	}
	w.Subnets = slices.Clone(w.Subnets)
	slices.Sort(w.Subnets)
	// The API documents 1460 when MTU is omitted. Preserve omission in the
	// receipt so subsequent readback must reproduce the same representation.
	// https://docs.cloud.google.com/compute/docs/reference/rest/v1/networks/get
	if w.MTU != nil && *w.MTU != 1460 {
		return nil, errNetworkInsert
	}
	return json.Marshal(w)
}

// observeSubmittedNetwork reads only the original operation and numeric network
// identity, never reconstructing a submission from listings. It verifies the
// reviewed base network fields and repeated automatic-route identities before
// dependencies are created. Routes, IAM and tags require separate custody/cleanup
// proof; this result grants no deletion, approval or mutation authority.
// Original completed-operation evidence survives a later observation failure.
func (c *ReadClient) observeSubmittedNetwork(ctx context.Context, s networkSubmission) (networkSubmissionReadback, error) {
	var result networkSubmissionReadback
	fail := func() (networkSubmissionReadback, error) {
		result.observedAt = time.Time{}
		result.validUntil = time.Time{}
		return result, &ReadError{kind: ReadFailureIdentity, source: "submitted network readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	original, err := parseNetworkSubmission(s.response, s.target, s.dispatchedAt, s.receivedAt)
	if err != nil || original.operationID != s.operationID || original.operationName != s.operationName || original.networkID != s.networkID || original.networkName != s.networkName {
		return fail()
	}
	s = original
	var originalWire networkSubmissionWire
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
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project})
	if err != nil || !fresh() {
		return fail()
	}
	operationArgs := globalArguments(common, "compute", "operations", "describe", s.operationName, "--global", "--format=json("+submittedNetworkOperationFields+")")
	readOperation := func() ([]byte, networkSubmissionWire, error) {
		raw, err := c.run(ctx, "submitted network operation", operationArgs)
		if err != nil || !fresh() {
			return nil, networkSubmissionWire{}, errNetworkInsert
		}
		parsed, err := parseNetworkSubmission(raw, s.target, s.dispatchedAt, previous)
		if err != nil || parsed.operationID != s.operationID || parsed.operationName != s.operationName || parsed.networkID != s.networkID {
			return nil, networkSubmissionWire{}, errNetworkInsert
		}
		var w networkSubmissionWire
		if json.Unmarshal(raw, &w) != nil || w.Status != "DONE" || !w.InsertTime.Equal(originalWire.InsertTime) || (!originalWire.StartTime.IsZero() && !w.StartTime.Equal(originalWire.StartTime)) || (!originalWire.EndTime.IsZero() && !w.EndTime.Equal(originalWire.EndTime)) {
			return nil, w, errNetworkInsert
		}
		encoded, err := json.Marshal(w)
		return encoded, w, err
	}
	op, wire, err := readOperation()
	if err != nil {
		return fail()
	}
	result.operation = bytes.Clone(op)
	networkArgs := globalArguments(common, "compute", "networks", "describe", s.networkID, "--format=json("+submittedNetworkFields+")")
	routeArgs := globalArguments(common, "compute", "routes", "list", "--filter=network=https://www.googleapis.com/compute/v1/projects/"+s.target.Project+"/global/networks/"+s.networkName, networkRoutesFormat)
	for i := 0; i < 3; i++ {
		raw, err := c.run(ctx, "submitted network identity", networkArgs)
		if err != nil || !fresh() {
			return fail()
		}
		network, err := matchSubmittedNetwork(raw, s, wire)
		if err != nil {
			return fail()
		}
		if i > 0 && !bytes.Equal(network, result.network) {
			return fail()
		}
		result.network = bytes.Clone(network)
		if i == 2 {
			break
		}
		rawRoutes, err := c.run(ctx, "submitted network routes", routeArgs)
		if err != nil || !fresh() {
			return fail()
		}
		routes, err := parseAutomaticNetworkRoutes(rawRoutes, s.target.Project, "projects/"+s.target.Project+"/global/networks/"+s.networkName, s.dispatchedAt, wire.EndTime)
		if err != nil || (i > 0 && routes[0] != result.routes[0]) {
			return fail()
		}
		result.routes = routes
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
