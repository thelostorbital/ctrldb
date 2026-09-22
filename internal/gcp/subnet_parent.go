// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

type subnetParentAttachment struct {
	submission subnetSubmission
	proof      subnetSubmissionReadback
}
type subnetParentReadback struct {
	operation, network, subnet []byte
	projectNumber              string
	observedAt, validUntil     time.Time
}

func completedParentOperation(raw []byte, s networkSubmission, at time.Time) (networkSubmissionWire, error) {
	var original, current networkSubmissionWire
	parsed, err := parseNetworkSubmission(raw, s.target, s.dispatchedAt, at)
	if err != nil || parsed.networkID != s.networkID || parsed.operationID != s.operationID || parsed.operationName != s.operationName || json.Unmarshal(s.response, &original) != nil || json.Unmarshal(raw, &current) != nil || current.Status != "DONE" || !current.InsertTime.Equal(original.InsertTime) || (!original.StartTime.IsZero() && !current.StartTime.Equal(original.StartTime)) || (!original.EndTime.IsZero() && !current.EndTime.Equal(original.EndTime)) {
		return networkSubmissionWire{}, errNetworkInsert
	}
	return current, nil
}

func subnetParentAttachmentPath(a subnetParentAttachment, parent networkSubmission, at time.Time) (string, subnetSubmissionWire, error) {
	fail := func() (string, subnetSubmissionWire, error) { return "", subnetSubmissionWire{}, errSubnetInsert }
	s, p := a.submission, a.proof
	original, err := parseSubnetSubmission(s.response, s.target, s.dispatchedAt, s.receivedAt)
	if err != nil || original.subnetID != s.subnetID || original.operationID != s.operationID || original.operationName != s.operationName || original.subnetName != s.subnetName || s.target.Account != parent.target.Account || s.target.Project != parent.target.Project || s.target.NetworkID != parent.networkID || s.target.RequestID == parent.target.RequestID || s.dispatchedAt.Before(parent.receivedAt) || s.receivedAt.After(at) || p.observedAt.IsZero() || at.Before(p.observedAt) || !at.Before(p.validUntil) || p.projectNumber == "" || p.route.IncarnationID == "" {
		return fail()
	}
	// Readback stores a canonical typed operation with error:null, whereas
	// original provider responses must omit error. Require the exact internal
	// encoding before removing that known empty field for receipt validation.
	var canonicalOp subnetSubmissionWire
	if decodeNetworkProviderJSON(p.operation, &canonicalOp) != nil || !bytes.Equal(canonicalOp.Error, []byte("null")) {
		return fail()
	}
	canonical, err := json.Marshal(canonicalOp)
	if err != nil || !bytes.Equal(canonical, p.operation) {
		return fail()
	}
	providerShape := bytes.Replace(canonical, []byte(`"error":null,`), nil, 1)
	completed, err := parseSubnetSubmission(providerShape, s.target, s.dispatchedAt, p.observedAt)
	if err != nil || completed.subnetID != s.subnetID || completed.operationID != s.operationID || completed.operationName != s.operationName {
		return fail()
	}
	var originalOp, op subnetSubmissionWire
	var body provisionedSubnetBody
	if json.Unmarshal(s.response, &originalOp) != nil || json.Unmarshal(p.operation, &op) != nil || json.Unmarshal(s.target.Body, &body) != nil || body.Network != "projects/"+parent.target.Project+"/global/networks/"+parent.networkName || op.Status != "DONE" || !op.InsertTime.Equal(originalOp.InsertTime) || (!originalOp.StartTime.IsZero() && !op.StartTime.Equal(originalOp.StartTime)) || (!originalOp.EndTime.IsZero() && !op.EndTime.Equal(originalOp.EndTime)) {
		return fail()
	}
	if _, err := matchSubmittedSubnet(p.subnet, s, op); err != nil {
		return fail()
	}
	return "projects/" + s.target.Project + "/regions/" + s.target.Region + "/subnetworks/" + s.subnetName, op, nil
}

// Verify the original parent's completion and full reviewed profile before
// main (no child) or restore (one proven main child) subnet preparation. Routes
// and IAM are checked separately by preparation. No listing grants custody.
func (c *ReadClient) observeSubnetParent(ctx context.Context, parent networkSubmission, children []subnetParentAttachment, until time.Time) (subnetParentReadback, error) {
	var result subnetParentReadback
	fail := func() (subnetParentReadback, error) {
		result.observedAt = time.Time{}
		result.validUntil = time.Time{}
		return result, &ReadError{kind: ReadFailureIdentity, source: "subnet parent"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || len(children) > 1 {
		return fail()
	}
	original, err := parseNetworkSubmission(parent.response, parent.target, parent.dispatchedAt, parent.receivedAt)
	if err != nil || original.networkID != parent.networkID || original.networkName != parent.networkName || original.operationID != parent.operationID || original.operationName != parent.operationName {
		return fail()
	}
	parent = original
	children = append([]subnetParentAttachment(nil), children...)
	for i := range children {
		a := &children[i]
		a.submission.target.Body = bytes.Clone(a.submission.target.Body)
		a.submission.response = bytes.Clone(a.submission.response)
		a.proof.operation = bytes.Clone(a.proof.operation)
		a.proof.subnet = bytes.Clone(a.proof.subnet)
		a.proof.parent = bytes.Clone(a.proof.parent)
	}
	started := c.clock().UTC()
	if started.IsZero() || started.Before(parent.receivedAt) || !started.Before(until) || until.After(started.Add(c.evidenceTTL)) {
		return fail()
	}
	var paths []string
	var childOp subnetSubmissionWire
	if len(children) == 1 {
		path, op, err := subnetParentAttachmentPath(children[0], parent, started)
		if err != nil {
			return fail()
		}
		paths = []string{path}
		childOp = op
		if children[0].proof.validUntil.Before(until) {
			until = children[0].proof.validUntil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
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
	common, _, err := c.readIdentity(ctx, commandContext{account: parent.target.Account, project: parent.target.Project})
	if err != nil || !fresh() || (len(children) == 1 && common.projectNumber != children[0].proof.projectNumber) {
		return fail()
	}
	operationArgs := globalArguments(common, "compute", "operations", "describe", parent.operationName, "--global", "--format=json("+submittedNetworkOperationFields+")")
	readOperation := func() ([]byte, networkSubmissionWire, error) {
		raw, err := c.run(ctx, "subnet parent operation", operationArgs)
		if err != nil || !fresh() {
			return nil, networkSubmissionWire{}, errNetworkInsert
		}
		op, err := completedParentOperation(raw, parent, previous)
		if err != nil {
			return nil, op, err
		}
		encoded, err := json.Marshal(op)
		return encoded, op, err
	}
	operation, op, err := readOperation()
	if err != nil {
		return fail()
	}
	result.operation = bytes.Clone(operation)
	if len(children) == 1 && children[0].submission.dispatchedAt.Before(op.EndTime) {
		return fail()
	}
	for i := 0; i < 3; i++ {
		raw, err := c.run(ctx, "subnet parent network", globalArguments(common, "compute", "networks", "describe", parent.networkID, "--format=json("+submittedNetworkFields+")"))
		if err != nil || !fresh() {
			return fail()
		}
		network, err := matchSubmittedNetworkAttachments(raw, parent, op, paths)
		if err != nil || (i > 0 && !bytes.Equal(network, result.network)) {
			return fail()
		}
		result.network = network
		if i == 2 || len(children) == 0 {
			continue
		}
		child := children[0].submission
		childCommon := common
		childCommon.region = child.target.Region
		raw, err = c.run(ctx, "subnet parent child", globalArguments(childCommon, "compute", "networks", "subnets", "describe", child.subnetID, "--region="+child.target.Region, "--format=json("+submittedSubnetFields+")"))
		if err != nil || !fresh() {
			return fail()
		}
		subnet, err := matchSubmittedSubnet(raw, child, childOp)
		if err != nil || !bytes.Equal(subnet, children[0].proof.subnet) || (i > 0 && !bytes.Equal(subnet, result.subnet)) {
			return fail()
		}
		result.subnet = subnet
	}
	after, _, err := readOperation()
	if err != nil || !bytes.Equal(after, operation) {
		return fail()
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	result.projectNumber = common.projectNumber
	result.observedAt = previous
	result.validUntil = until
	return result, nil
}
