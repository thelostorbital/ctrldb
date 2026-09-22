// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"time"
)

// Read observations only. The executor must separately establish reviewed-plan
// approval, original parent custody, and continuous deployment ownership.
type subnetPreparation struct {
	baseline                  submittedSubnetRouteBaseline
	permissions               subnetPermissionsWire
	inventory                 []byte
	parentBefore, parentAfter subnetParentReadback
}

func (p subnetPreparation) validFor(target sdkSubnetInsertTarget, at time.Time) bool {
	return target.valid() && p.permissions.granted() && len(p.inventory) > 0 &&
		p.baseline.validFor(subnetSubmission{target: target, dispatchedAt: at})
}

// Read the entire project, including other regions and secondary ranges. The
// conservative phase-1 profile refuses any overlapping project subnet range.
// Canonicalize order, but never discard duplicates or malformed entries.
func subnetPreparationInventory(raw []byte, target sdkSubnetInsertTarget) ([]byte, error) {
	if !target.valid() || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		return nil, errSubnetInsert
	}
	var items []subnetWire
	if decodeNetworkProviderJSON(raw, &items) != nil || !backupAuditExactJSON(raw, "name region ipCidrRange secondaryIpRanges selfLink") {
		return nil, errSubnetInsert
	}
	var body provisionedSubnetBody
	_ = json.Unmarshal(target.Body, &body)
	wanted, _ := netip.ParsePrefix(body.CIDR)
	seen := map[string]bool{}
	for i := range items {
		item := &items[i]
		region, ok := normalizeComputeLocation(item.Region, target.Project, "regions")
		path := "projects/" + target.Project + "/regions/" + region + "/subnetworks/" + item.Name
		if !ok || !networkNamePattern.MatchString(item.Name) || !computeSelfLinkMatches(item.SelfLink, path) || seen[path] || (region == target.Region && item.Name == body.Name) {
			return nil, errSubnetInsert
		}
		seen[path] = true
		ranges := map[string]bool{}
		check := func(value string) bool {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix != prefix.Masked() || !prefix.Addr().Is4() || prefix.Overlaps(wanted) || ranges[value] {
				return false
			}
			ranges[value] = true
			return true
		}
		if !check(item.IPCIDRRange) {
			return nil, errSubnetInsert
		}
		for _, secondary := range item.SecondaryIPRanges {
			if !check(secondary.IPCIDRRange) {
				return nil, errSubnetInsert
			}
		}
		if item.SecondaryIPRanges == nil {
			item.SecondaryIPRanges = []struct {
				IPCIDRRange string `json:"ipCidrRange"`
			}{}
		}
		sort.Slice(item.SecondaryIPRanges, func(a, b int) bool {
			return item.SecondaryIPRanges[a].IPCIDRRange < item.SecondaryIPRanges[b].IPCIDRRange
		})
		item.Region = "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + region
		item.SelfLink = "https://www.googleapis.com/compute/v1/" + path
	}
	sort.Slice(items, func(i, j int) bool { return items[i].SelfLink < items[j].SelfLink })
	return json.Marshal(items)
}

// The UUID already exists before this read. All evidence expires at the caller's
// original deadline; nested readers cannot renew it. Two route/parent baselines
// bracket both full inventories and exact IAM checks. Nothing here inserts.
func (c *ReadClient) observeSubnetPreparation(ctx context.Context, target sdkSubnetInsertTarget, until time.Time) (subnetPreparation, error) {
	fail := func() (subnetPreparation, error) {
		return subnetPreparation{}, &ReadError{kind: ReadFailureIdentity, source: "subnet preparation"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !target.valid() {
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	started := c.clock().UTC()
	if started.IsZero() || !started.Before(until) || until.After(started.Add(c.evidenceTTL)) {
		return fail()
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
	baseline, err := c.observeSubnetRouteBaseline(ctx, target)
	if err != nil || !fresh() {
		return fail()
	}
	common := commandContext{account: target.Account, project: target.Project, region: target.Region, projectNumber: baseline.projectNumber}
	readInventory := func() ([]byte, error) {
		raw, err := c.run(ctx, schemaSubnets, globalArguments(common, "compute", "networks", "subnets", "list", allSubnetFormat))
		if err != nil || !fresh() {
			return nil, errSubnetInsert
		}
		return subnetPreparationInventory(raw, target)
	}
	inventory, err := readInventory()
	if err != nil {
		return fail()
	}
	var body provisionedSubnetBody
	_ = json.Unmarshal(target.Body, &body)
	permissions, err := c.readSubnetPermissions(ctx, common, subnetPermissionsTarget{target.Account, target.Project, target.Region, body.Name, target.NetworkID}, until)
	if err != nil || !permissions.granted() || !fresh() {
		return fail()
	}
	finalInventory, err := readInventory()
	if err != nil || !bytes.Equal(inventory, finalInventory) {
		return fail()
	}
	final, err := c.observeSubnetRouteBaseline(ctx, target)
	if err != nil || !fresh() || final.projectNumber != baseline.projectNumber || !bytes.Equal(final.parent, baseline.parent) || !bytes.Equal(final.routes, baseline.routes) {
		return fail()
	}
	baseline.observedAt = previous
	baseline.validUntil = until
	return subnetPreparation{baseline: baseline, permissions: permissions, inventory: inventory}, nil
}
