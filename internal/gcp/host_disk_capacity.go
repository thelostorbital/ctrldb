// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strconv"
	"time"
)

// HostDiskCapacity describes provider capacity, not mounted filesystem space.
// SizeGiB uses the same unit as the approved Compute disk creation request.
type HostDiskCapacity struct {
	SizeGiB int64
	Type    string
}

// HostDiskCapacityBinding is read evidence only. It carries neither mutation
// authority nor guest verification. Its contents cannot be restored from JSON.
type HostDiskCapacityBinding struct {
	attachment HostDiskBinding
	boot, data HostDiskCapacity
}

func (b HostDiskCapacityBinding) Attachment() HostDiskBinding { return b.attachment }
func (b HostDiskCapacityBinding) Boot() HostDiskCapacity      { return b.boot }
func (b HostDiskCapacityBinding) Data() HostDiskCapacity      { return b.data }

// Matches compares the complete reviewed target and both disk capacities at
// the current time. A data resize does not permit a changed boot disk or type.
func (b HostDiskCapacityBinding) Matches(target HostDiskTarget, boot, data HostDiskCapacity, at time.Time) bool {
	return !b.attachment.observedAt.IsZero() && !at.Before(b.attachment.observedAt) && at.Before(b.attachment.validUntil) &&
		b.attachment.target == target && b.boot == boot && b.data == data
}

// ObserveHostDiskCapacity repeats the entire numeric-ID VM/boot/data observation
// with capacity and disk type included in the comparison between passes. It
// does not make those provider reads atomic or fence other cloud actors.
func (c *ReadClient) ObserveHostDiskCapacity(ctx context.Context, target HostDiskTarget) (HostDiskCapacityBinding, error) {
	attachment, snapshot, err := c.observeHostDisks(ctx, target, true)
	if err != nil {
		return HostDiskCapacityBinding{}, err
	}
	return HostDiskCapacityBinding{attachment, snapshot.Disks[0].capacity(target), snapshot.Disks[1].capacity(target)}, nil
}

type hostDiskCapacityWire struct {
	hostDiskWire
	SizeGb string `json:"sizeGb,omitempty"`
	Type   string `json:"type,omitempty"`
}

func (w hostDiskCapacityWire) validCapacity(target HostDiskTarget, required bool) bool {
	if !required {
		// Preserve the narrow projection contract of ObserveHostDisks.
		return w.SizeGb == "" && w.Type == ""
	}
	return w.capacity(target) != (HostDiskCapacity{})
}

func (w hostDiskCapacityWire) capacity(target HostDiskTarget) HostDiskCapacity {
	size, err := strconv.ParseInt(w.SizeGb, 10, 64)
	if err != nil || size < 1 || size > 65536 || strconv.FormatInt(size, 10) != w.SizeGb {
		return HostDiskCapacity{}
	}
	for _, kind := range []string{"pd-standard", "pd-balanced", "pd-ssd"} {
		if computeSelfLinkMatches(w.Type, "projects/"+target.Project+"/zones/"+target.Zone+"/diskTypes/"+kind) {
			return HostDiskCapacity{size, kind}
		}
	}
	return HostDiskCapacity{}
}
