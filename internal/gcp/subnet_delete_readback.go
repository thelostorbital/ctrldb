// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"time"
)

// subnetDeletionReadback preserves the original completed operation and two
// complete project subnet inventories. A claimed cleanup also requires two
// complete route inventories. This evidence is not custody or cleanup authority.
type subnetDeletionReadback struct {
	operation      []byte
	inventory      [2][]byte
	routeInventory [2][]byte
	observedAt     time.Time
}

// observeOriginalSubnetDeletion requires the original insertion identity and
// numeric DELETE target to agree. A same-name replacement anywhere in the
// target region blocks an absence conclusion, even after DELETE reports DONE.
func (c *ReadClient) observeOriginalSubnetDeletion(ctx context.Context, deletion subnetDeletionSubmission, creation subnetSubmission, projectNumber string, until time.Time, interval time.Duration) (subnetDeletionReadback, error) {
	fail := func(partial subnetDeletionReadback) (subnetDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric subnet deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || interval <= 0 || interval > time.Second {
		return fail(subnetDeletionReadback{})
	}
	original, err := parseSubnetSubmission(creation.response, creation.target, creation.dispatchedAt, creation.receivedAt)
	if err != nil || original.subnetID != creation.subnetID || original.subnetName != creation.subnetName ||
		original.subnetID != deletion.target.SubnetID || original.subnetName != deletion.target.SubnetName ||
		original.target.Account != deletion.target.Account || original.target.Project != deletion.target.Project ||
		original.target.Region != deletion.target.Region || deletion.dispatchedAt.Before(creation.receivedAt) {
		return fail(subnetDeletionReadback{})
	}
	return c.observeNumericSubnetDeletion(ctx, deletion, projectNumber, nil, until, interval)
}

// observeNumericSubnetDeletion is the common read-only proof for the newer
// insertion submission and the older immutable cleanup claim. For the latter,
// the caller must first verify original creation custody and the route against
// the recorded insertion. A supplied route must also be absent twice.
func (c *ReadClient) observeNumericSubnetDeletion(ctx context.Context, deletion subnetDeletionSubmission, projectNumber string, route *NetworkRouteEvidence, until time.Time, interval time.Duration) (subnetDeletionReadback, error) {
	fail := func(partial subnetDeletionReadback) (subnetDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric subnet deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || interval <= 0 || interval > time.Second ||
		(route != nil && (!validNetworkID(route.IncarnationID) || !networkNamePattern.MatchString(route.Name) ||
			!computeSelfLinkMatches(route.ProviderID, "projects/"+deletion.target.Project+"/global/routes/"+route.Name) || route.CreationTime.IsZero())) {
		return fail(subnetDeletionReadback{})
	}
	completed, err := c.waitOriginalSubnetDeletionOperation(ctx, deletion, projectNumber, until, interval)
	if err != nil {
		return fail(subnetDeletionReadback{})
	}
	result := subnetDeletionReadback{operation: bytes.Clone(completed)}
	previous := c.clock().UTC()
	for pass := range 2 {
		if ctx.Err() != nil || previous.Before(deletion.receivedAt) || !previous.Before(until) {
			return fail(result)
		}
		common, _, err := c.readIdentity(ctx, commandContext{account: deletion.target.Account, project: deletion.target.Project, region: deletion.target.Region})
		if err != nil || common.projectNumber != projectNumber {
			return fail(result)
		}
		raw, err := c.run(ctx, "numeric subnet deletion project inventory", globalArguments(common,
			"compute", "networks", "subnets", "list", "--format=json(id,name,region)"))
		if err != nil || ctx.Err() != nil || !absentFromCompleteSubnetInventory(raw, deletion.target) {
			return fail(result)
		}
		result.inventory[pass] = bytes.Clone(raw)
		if route != nil {
			raw, err = c.run(ctx, "numeric subnet deletion project route inventory", globalArguments(common,
				"compute", "routes", "list", "--format=json(id,name)"))
			if err != nil || ctx.Err() != nil || !absentFromCompleteNetworkInventory(raw, route.IncarnationID, route.Name) {
				return fail(result)
			}
			result.routeInventory[pass] = bytes.Clone(raw)
		}
		now := c.clock().UTC()
		if now.Before(previous) || !now.Before(until) {
			return fail(result)
		}
		previous = now
		if pass == 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fail(result)
			case <-timer.C:
			}
		}
	}
	result.observedAt = previous
	return result, nil
}

type subnetAbsenceWire struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Region string `json:"region"`
}

func absentFromCompleteSubnetInventory(raw []byte, target sdkSubnetDeleteIDTarget) bool {
	var items []subnetAbsenceWire
	if !target.valid() || len(raw) == 0 || len(raw) > readStdoutLimit ||
		!backupAuditExactJSON(raw, "id name region") || decodeNetworkProviderJSON(raw, &items) != nil || items == nil {
		return false
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, item := range items {
		region, ok := normalizeComputeLocation(item.Region, target.Project, "regions")
		key := region + "/" + item.Name
		if !ok || !validNetworkID(item.ID) || !networkNamePattern.MatchString(item.Name) ||
			ids[item.ID] || names[key] || item.ID == target.SubnetID ||
			(region == target.Region && item.Name == target.SubnetName) {
			return false
		}
		ids[item.ID], names[key] = true, true
	}
	return true
}
