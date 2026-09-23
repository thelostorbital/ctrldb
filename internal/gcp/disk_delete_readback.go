// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"time"
)

// diskDeletionReadback retains the exact completed operation and two complete
// project disk inventories. It grants no cleanup authority or terminal record.
type diskDeletionReadback struct {
	operation  []byte
	inventory  [2][]byte
	observedAt time.Time
}

// observeOriginalDiskDeletion binds the original creation submission to the
// numeric DELETE operation, then requires the original ID and any same-name
// replacement to be absent from two complete, unfiltered project inventories.
func (c *ReadClient) observeOriginalDiskDeletion(ctx context.Context, deletion diskDeletionSubmission, creation diskSubmission, projectNumber string, until time.Time, interval time.Duration) (diskDeletionReadback, error) {
	fail := func(partial diskDeletionReadback) (diskDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric disk deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || interval <= 0 || interval > time.Second {
		return fail(diskDeletionReadback{})
	}
	original, err := parseDiskSubmission(creation.response, creation.target, creation.dispatchedAt, creation.receivedAt)
	if err != nil || original.diskID != creation.diskID || original.diskName != creation.diskName ||
		original.diskID != deletion.target.DiskID || original.diskName != deletion.target.DiskName ||
		original.target.Account != deletion.target.Account || original.target.Project != deletion.target.Project ||
		original.target.Zone != deletion.target.Zone || deletion.dispatchedAt.Before(creation.receivedAt) {
		return fail(diskDeletionReadback{})
	}
	completed, err := c.waitOriginalDiskDeletionOperation(ctx, deletion, projectNumber, until, interval)
	if err != nil {
		return fail(diskDeletionReadback{})
	}
	result := diskDeletionReadback{operation: bytes.Clone(completed)}
	previous := c.clock().UTC()
	for pass := range 2 {
		if ctx.Err() != nil || previous.Before(deletion.receivedAt) || !previous.Before(until) {
			return fail(result)
		}
		common, _, err := c.readIdentity(ctx, commandContext{account: deletion.target.Account, project: deletion.target.Project, zone: deletion.target.Zone})
		if err != nil || common.projectNumber != projectNumber {
			return fail(result)
		}
		raw, err := c.run(ctx, "numeric disk deletion project inventory", globalArguments(common, "compute", "disks", "list", "--format=json(id,name,zone)"))
		if err != nil || ctx.Err() != nil ||
			!absentFromCompleteInstanceInventory(raw, deletion.target.Project, deletion.target.Zone, original.diskID, original.diskName) {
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
