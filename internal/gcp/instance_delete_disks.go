// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// instanceDiskDeletionReadback retains two complete project disk inventories.
// It is observation only: the caller must separately prove disk creation
// custody, authorize deletion of a retained data disk, and record its outcome.
type instanceDiskDeletionReadback struct {
	vmInventory [2][]byte
	inventory   [2][]byte
	observedAt  time.Time
}

// observeOriginalInstanceDisksDeleted refuses to complete VM cleanup while
// either original disk ID or a same-name replacement remains in the VM zone.
// The caller supplies disk identities from their original creation receipts;
// this observer binds their names to the reviewed VM attachment request.
func (c *ReadClient) observeOriginalInstanceDisksDeleted(ctx context.Context, deletion instanceDeletionSubmission, creation instanceSubmission, vm instanceDeletionReadback, disks HostDiskTarget, projectNumber string, until time.Time, interval time.Duration) (instanceDiskDeletionReadback, error) {
	fail := func(partial instanceDiskDeletionReadback) (instanceDiskDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric VM disk deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || interval <= 0 || interval > time.Second {
		return fail(instanceDiskDeletionReadback{})
	}
	now := c.clock().UTC()
	if !validHostDiskTarget(disks, now) || vm.observedAt.IsZero() || now.Before(vm.observedAt) ||
		until.After(vm.observedAt.Add(15*time.Minute)) || !now.Before(until) ||
		disks.Account != deletion.target.Account || disks.Project != deletion.target.Project || disks.Zone != deletion.target.Zone ||
		disks.Instance.ID != deletion.target.InstanceID {
		return fail(instanceDiskDeletionReadback{})
	}
	original, err := parseInstanceSubmission(creation.response, creation.target, creation.dispatchedAt, creation.receivedAt)
	if err != nil || original.instanceID != creation.instanceID || original.instanceName != creation.instanceName ||
		original.instanceID != disks.Instance.ID || original.instanceName != disks.Instance.Name ||
		original.target.Account != disks.Account || original.target.Project != disks.Project || original.target.Zone != disks.Zone ||
		deletion.dispatchedAt.Before(creation.receivedAt) || disks.Instance.CreatedAt.Before(creation.dispatchedAt) ||
		disks.Instance.CreatedAt.After(deletion.dispatchedAt) || disks.Boot.CreatedAt.After(disks.Instance.CreatedAt) ||
		disks.Data.CreatedAt.After(disks.Instance.CreatedAt) {
		return fail(instanceDiskDeletionReadback{})
	}
	var reviewed instanceExpectedBody
	if json.Unmarshal(creation.target.Body, &reviewed) != nil || len(reviewed.Disks) != 2 {
		return fail(instanceDiskDeletionReadback{})
	}
	for i, disk := range []HostDiskIdentity{disks.Boot, disks.Data} {
		want := reviewed.Disks[i]
		if disk.Device != want.DeviceName || want.Boot != (i == 0) ||
			want.Source != "projects/"+disks.Project+"/zones/"+disks.Zone+"/disks/"+disk.Name {
			return fail(instanceDiskDeletionReadback{})
		}
	}
	completed, err := parseInstanceDeletionSubmission(vm.operation, deletion.target, deletion.dispatchedAt, vm.observedAt)
	if err != nil || completed.operationID != deletion.operationID || completed.operationName != deletion.operationName {
		return fail(instanceDiskDeletionReadback{})
	}
	var operation instanceSubmissionWire
	if json.Unmarshal(vm.operation, &operation) != nil || operation.Status != "DONE" {
		return fail(instanceDiskDeletionReadback{})
	}
	for _, raw := range vm.inventory {
		if !absentFromCompleteInstanceInventory(raw, disks.Project, disks.Zone, disks.Instance.ID, disks.Instance.Name) {
			return fail(instanceDiskDeletionReadback{})
		}
	}
	var result instanceDiskDeletionReadback
	previous := now
	for pass := range 2 {
		if ctx.Err() != nil || !previous.Before(until) {
			return fail(result)
		}
		common, _, err := c.readIdentity(ctx, commandContext{account: disks.Account, project: disks.Project, zone: disks.Zone})
		if err != nil || common.projectNumber != projectNumber {
			return fail(result)
		}
		vms, err := c.run(ctx, "numeric VM disk deletion project VM inventory", globalArguments(common, "compute", "instances", "list", "--format=json(id,name,zone)"))
		if err != nil || ctx.Err() != nil ||
			!absentFromCompleteInstanceInventory(vms, disks.Project, disks.Zone, disks.Instance.ID, disks.Instance.Name) {
			return fail(result)
		}
		result.vmInventory[pass] = bytes.Clone(vms)
		raw, err := c.run(ctx, "numeric VM disk deletion project inventory", globalArguments(common, "compute", "disks", "list", "--format=json(id,name,zone)"))
		if err != nil || ctx.Err() != nil ||
			!absentFromCompleteInstanceInventory(raw, disks.Project, disks.Zone, disks.Boot.ID, disks.Boot.Name) ||
			!absentFromCompleteInstanceInventory(raw, disks.Project, disks.Zone, disks.Data.ID, disks.Data.Name) {
			return fail(result)
		}
		result.inventory[pass] = bytes.Clone(raw)
		now = c.clock().UTC()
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
