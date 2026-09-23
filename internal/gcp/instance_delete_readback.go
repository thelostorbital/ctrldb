// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"strings"
	"time"
)

// instanceDeletionReadback retains the exact completed operation and both
// independently observed zonal VM inventories. It does not prove disk cleanup
// or authorize release of ownership or a terminal operation record.
type instanceDeletionReadback struct {
	operation  []byte
	inventory  [2][]byte
	observedAt time.Time
}

type instanceAbsenceWire struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Zone string `json:"zone"`
}

// observeOriginalInstanceDeletion follows only the original numeric DELETE
// operation and lists the complete project twice. A replacement at the
// original name, missing page evidence, or malformed inventory fails closed.
func (c *ReadClient) observeOriginalInstanceDeletion(ctx context.Context, deletion instanceDeletionSubmission, creation instanceSubmission, projectNumber string, until time.Time, interval time.Duration) (instanceDeletionReadback, error) {
	fail := func(partial instanceDeletionReadback) (instanceDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric VM deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || interval <= 0 || interval > time.Second {
		return fail(instanceDeletionReadback{})
	}
	original, err := parseInstanceSubmission(creation.response, creation.target, creation.dispatchedAt, creation.receivedAt)
	if err != nil || original.instanceID != creation.instanceID || original.instanceName != creation.instanceName ||
		original.instanceID != deletion.target.InstanceID || original.target.Account != deletion.target.Account ||
		original.target.Project != deletion.target.Project || original.target.Zone != deletion.target.Zone {
		return fail(instanceDeletionReadback{})
	}
	completed, err := c.waitOriginalInstanceDeletionOperation(ctx, deletion, projectNumber, until, interval)
	if err != nil {
		return fail(instanceDeletionReadback{})
	}
	result := instanceDeletionReadback{operation: bytes.Clone(completed)}
	previous := c.clock().UTC()
	for pass := range 2 {
		if ctx.Err() != nil || previous.Before(deletion.receivedAt) || !previous.Before(until) {
			return fail(result)
		}
		common, _, err := c.readIdentity(ctx, commandContext{account: deletion.target.Account, project: deletion.target.Project, zone: deletion.target.Zone})
		if err != nil || common.projectNumber != projectNumber {
			return fail(result)
		}
		args := globalArguments(common, "compute", "instances", "list", "--format=json(id,name,zone)")
		raw, err := c.run(ctx, "numeric VM deletion project inventory", args)
		if err != nil || ctx.Err() != nil || !absentFromCompleteInstanceInventory(raw, deletion.target.Project, deletion.target.Zone, original.instanceID, original.instanceName) {
			return fail(result)
		}
		result.inventory[pass] = bytes.Clone(raw)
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

func absentFromCompleteInstanceInventory(raw []byte, project, zone, originalID, originalName string) bool {
	var items []instanceAbsenceWire
	if len(raw) == 0 || len(raw) > readStdoutLimit || decodeNetworkProviderJSON(raw, &items) != nil ||
		!backupAuditExactJSON(raw, "id name zone") || items == nil ||
		!iamProjectIDPattern.MatchString(project) || !hostDiskZonePattern.MatchString(zone) ||
		!validNetworkID(originalID) || !networkNamePattern.MatchString(originalName) {
		return false
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, item := range items {
		cut := strings.LastIndex(item.Zone, "/zones/")
		if cut < 0 {
			return false
		}
		itemZone := item.Zone[cut+len("/zones/"):]
		if !hostDiskZonePattern.MatchString(itemZone) || !computeSelfLinkMatches(item.Zone, "projects/"+project+"/zones/"+itemZone) ||
			!validNetworkID(item.ID) || !networkNamePattern.MatchString(item.Name) ||
			ids[item.ID] || names[itemZone+"/"+item.Name] || item.ID == originalID ||
			(itemZone == zone && item.Name == originalName) {
			return false
		}
		ids[item.ID], names[itemZone+"/"+item.Name] = true, true
	}
	return true
}
