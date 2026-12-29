// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// diskResizeObservation is provider-only completion evidence. No filesystem
// capacity, successful overall growth, lock release or further write authority
// can be inferred from it. Original operation evidence survives later failure.
type diskResizeObservation struct {
	operation              []byte
	capacity               HostDiskCapacityBinding
	observedAt, validUntil time.Time
}

// observeResizedDisk requires the original direct resize response. It waits
// only for that operation, then brackets a repeated numeric VM/boot/data
// observation with identical completed-operation observations. It never
// reconstructs a missing response by listing operations or reading disk size.
func (c *ReadClient) observeResizedDisk(ctx context.Context, submission diskResizeSubmission, target HostDiskTarget, boot, data HostDiskCapacity, projectNumber string, until time.Time) (diskResizeObservation, error) {
	var result diskResizeObservation
	fail := func() (diskResizeObservation, error) { return result, errDiskResize }
	if c == nil || c.clock == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	t := submission.target
	if !validHostDiskTarget(target, started) || t.Account != target.Account || t.Project != target.Project || t.Zone != target.Zone || t.DiskID != target.Data.ID || t.DiskName != target.Data.Name || data.SizeGiB != t.NewSizeGiB || target.Data.CreatedAt.After(submission.dispatchedAt) || !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	done, err := c.waitOriginalDiskResizeOperation(ctx, submission, projectNumber, until, time.Second)
	if err != nil {
		return fail()
	}
	result.operation = bytes.Clone(done)
	capacity, err := c.ObserveHostDiskCapacity(ctx, target)
	if err != nil || !capacity.Matches(target, boot, data, c.clock().UTC()) {
		return fail()
	}
	// Retain capacity only after the repeated operation read succeeds.
	after, err := c.waitOriginalDiskResizeOperation(ctx, submission, projectNumber, until, time.Second)
	var first, last diskSubmissionWire
	if err != nil || decodeNetworkProviderJSON(done, &first) != nil || decodeNetworkProviderJSON(after, &last) != nil {
		return fail()
	}
	firstJSON, _ := json.Marshal(first)
	lastJSON, _ := json.Marshal(last)
	finished := c.clock().UTC()
	if !bytes.Equal(firstJSON, lastJSON) || ctx.Err() != nil || finished.Before(started) || !finished.Before(until) || !capacity.Matches(target, boot, data, finished) {
		return fail()
	}
	result.capacity = capacity
	result.observedAt = started
	result.validUntil = capacity.Attachment().ValidUntil()
	if until.Before(result.validUntil) {
		result.validUntil = until
	}
	return result, nil
}
