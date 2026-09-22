// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// This is a bounded read observation, never mutation or cleanup authority.
// Admission must separately establish parent custody and continuous ownership.
type submittedSubnetRouteBaseline struct {
	targetDigest           [32]byte
	parent, routes         []byte
	projectNumber          string
	observedAt, validUntil time.Time
}

func subnetRouteTargetDigest(target sdkSubnetInsertTarget) [32]byte {
	raw, _ := json.Marshal(target)
	return sha256.Sum256(raw)
}
func (b submittedSubnetRouteBaseline) validFor(s subnetSubmission) bool {
	if b.targetDigest != subnetRouteTargetDigest(s.target) || b.projectNumber == "" || b.observedAt.IsZero() || b.validUntil.IsZero() || s.dispatchedAt.Before(b.observedAt) || !s.dispatchedAt.Before(b.validUntil) {
		return false
	}
	if _, err := matchSubnetParent(b.parent, s.target, b.observedAt); err != nil {
		return false
	}
	_, err := parseSubnetRouteBaseline(b.routes, s.target, b.observedAt)
	return err == nil
}
func submittedSubnetRouteArguments(common commandContext, target sdkSubnetInsertTarget) []string {
	var body provisionedSubnetBody
	_ = json.Unmarshal(target.Body, &body)
	return globalArguments(common, "compute", "routes", "list", "--filter=network=https://www.googleapis.com/compute/v1/"+body.Network, subnetRoutesFormat)
}

// Read twice between three numeric parent reads. The deadline starts before
// discovery and does not extend on subsequent reads. Bind the observation to
// the complete insertion target, including its original request UUID.
func (c *ReadClient) observeSubnetRouteBaseline(ctx context.Context, target sdkSubnetInsertTarget) (submittedSubnetRouteBaseline, error) {
	fail := func() (submittedSubnetRouteBaseline, error) {
		return submittedSubnetRouteBaseline{}, &ReadError{kind: ReadFailureIdentity, source: "subnet route baseline"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !target.valid() {
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	started := c.clock().UTC()
	if started.IsZero() {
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
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project, region: target.Region})
	if err != nil || !fresh() {
		return fail()
	}
	result := submittedSubnetRouteBaseline{targetDigest: subnetRouteTargetDigest(target), projectNumber: common.projectNumber}
	args := globalArguments(common, "compute", "networks", "describe", target.NetworkID, "--format=json("+submittedSubnetParentFields+")")
	for i := 0; i < 3; i++ {
		raw, err := c.run(ctx, "subnet baseline parent", args)
		if err != nil || !fresh() {
			return fail()
		}
		parent, err := matchSubnetParent(raw, target, started)
		if err != nil || (i > 0 && !bytes.Equal(parent, result.parent)) {
			return fail()
		}
		result.parent = bytes.Clone(parent)
		if i == 2 {
			break
		}
		raw, err = c.run(ctx, "subnet baseline routes", submittedSubnetRouteArguments(common, target))
		if err != nil || !fresh() {
			return fail()
		}
		routes, err := parseSubnetRouteBaseline(raw, target, started)
		if err != nil {
			return fail()
		}
		encoded, err := json.Marshal(routes)
		if err != nil || (i > 0 && !bytes.Equal(encoded, result.routes)) {
			return fail()
		}
		result.routes = encoded
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	result.observedAt = previous
	result.validUntil = until
	return result, nil
}
