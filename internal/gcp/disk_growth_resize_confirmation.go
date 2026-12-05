// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// A confirmed cloud resize is not filesystem completion. It retains the
// original process-local dispatch journal; imported outcome JSON grants nothing.
type diskGrowthResizeConfirmation struct {
	journal     *diskResizeJournal
	observation diskResizeObservation
}

func (v diskGrowthResizeConfirmation) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	if !v.durable(b, a, now) || now.Before(v.observation.observedAt) || !now.Before(v.observation.validUntil) {
		return false
	}
	j := v.journal
	return v.observation.capacity.Matches(j.host, j.boot, HostDiskCapacity{j.target.NewSizeGiB, j.oldData.Type}, now)
}

// durable is the confirmed resize's unchanged records, without the freshness
// of its capacity reading: later steps re-read the resized disk themselves.
func (v diskGrowthResizeConfirmation) durable(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	j := v.journal
	return j != nil && b.matchesApproval(a, now) && j.approval.Scope() == a.Scope() && j.submitted != nil && j.confirmationAttempted && j.unchanged() &&
		len(j.records["verified"].data) > 0 && j.host == b.source.host
}

// diskGrowthResizedAdmission admits the filesystem step's certificate: the
// durable resize confirmation and a fresh read of the disk at its new size.
type diskGrowthResizedAdmission struct {
	resized  diskGrowthResizeConfirmation
	capacity HostDiskCapacityBinding
	document []byte
}

func (v diskGrowthResizedAdmission) JSON() []byte        { return bytes.Clone(v.document) }
func (v diskGrowthResizedAdmission) observed() time.Time { return v.capacity.Attachment().ObservedAt() }
func (v diskGrowthResizedAdmission) expires() time.Time  { return v.capacity.Attachment().ValidUntil() }
func (v diskGrowthResizedAdmission) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	j := v.resized.journal
	return len(v.document) > 0 && v.resized.durable(b, a, now) &&
		v.capacity.Matches(j.host, j.boot, HostDiskCapacity{j.target.NewSizeGiB, j.oldData.Type}, now)
}

func (c *ReadClient) readDiskGrowthResizedAdmission(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, resized diskGrowthResizeConfirmation) (growthCredentialAdmission, error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !resized.durable(b, a, c.clock().UTC()) {
		return nil, errDiskResize
	}
	j := resized.journal
	capacity, err := c.ObserveHostDiskCapacity(ctx, j.host)
	now := c.clock().UTC()
	if err != nil || !capacity.Matches(j.host, j.boot, HostDiskCapacity{j.target.NewSizeGiB, j.oldData.Type}, now) {
		return nil, errDiskResize
	}
	document, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ResizeVerifiedSHA256 string
		Boot, Data                                   HostDiskCapacity
		ObservedAt, ValidUntil                       time.Time
	}{"DiskGrowthResizedAdmissionV1", a.Scope().EnvelopeSHA256, backupHash(j.records["verified"].data), capacity.Boot(), capacity.Data(), capacity.Attachment().ObservedAt(), capacity.Attachment().ValidUntil()})
	if err != nil {
		return nil, errDiskResize
	}
	v := diskGrowthResizedAdmission{resized, capacity, document}
	if !v.matches(b, a, now) {
		return nil, errDiskResize
	}
	return v, nil
}

// Confirmation never accepts a caller-supplied submission. Only this handle's
// successfully persisted original dispatch can be observed. Each failed read
// preserves available operation evidence but cannot authorize filesystem growth.
func (j *diskResizeJournal) confirm(ctx context.Context, c *ReadClient, owner *control.DeploymentOwnership) (diskGrowthResizeConfirmation, error) {
	fail := func() (diskGrowthResizeConfirmation, error) { return diskGrowthResizeConfirmation{}, errDiskResize }
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.confirmationAttempted {
		return fail()
	}
	j.confirmationAttempted = true
	if c == nil || c.clock == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || owner == nil || !j.consumed || j.submitted == nil || !j.unchanged() {
		return fail()
	}
	for _, kind := range []string{"outcome-intent", "outcome", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	review, err := j.approval.ReviewedDiskGrowth()
	started := c.clock().UTC()
	if err != nil || !j.approval.ValidAt(started) || started.Before(j.submitted.receivedAt) || !started.Before(j.until) {
		return fail()
	}
	if j.write("outcome-intent", struct {
		Schema, SubmissionSHA256 string
		StartedAt, ValidUntil    time.Time
	}{"DiskGrowthResizeConfirmationIntentV1", backupHash(j.records["submission"].data), started, j.until}) != nil {
		return fail()
	}
	var observation diskResizeObservation
	var completed time.Time
	data := HostDiskCapacity{j.target.NewSizeGiB, j.oldData.Type}
	_, stageErr := control.DuringDiskGrowthStage(ctx, owner, j.approval, j.until, func(callCtx context.Context) error {
		if !j.unchanged() {
			return errDiskResize
		}
		var readErr error
		observation, readErr = c.observeResizedDisk(callCtx, *j.submitted, j.host, j.boot, data, review.ProjectNumber, j.until)
		completed = c.clock().UTC()
		verified := readErr == nil && callCtx.Err() == nil && !completed.Before(started) && !observation.observedAt.Before(started) && completed.Before(j.until) && completed.Before(observation.validUntil) && observation.capacity.Matches(j.host, j.boot, data, completed) && j.approval.ValidAt(completed)
		// Persist the operation even if later capacity observation failed. This
		// record does not itself establish continuously owned verification.
		if j.write("outcome", struct {
			Schema                              string
			Operation                           json.RawMessage
			CapacityVerified                    bool
			Host                                HostDiskTarget
			Boot, Data                          HostDiskCapacity
			ObservedAt, CompletedAt, ValidUntil time.Time
		}{"DiskGrowthResizeOutcomeV1", observation.operation, verified, j.host, j.boot, data, observation.observedAt, completed, observation.validUntil}) != nil || !verified {
			return errDiskResize
		}
		return nil
	})
	now := c.clock().UTC()
	if stageErr != nil || ctx.Err() != nil || now.Before(completed) || !now.Before(j.until) || !now.Before(observation.validUntil) || !j.approval.ValidAt(now) || !j.unchanged() || !observation.capacity.Matches(j.host, j.boot, data, now) {
		return fail()
	}
	if j.write("verified", struct {
		Schema, OutcomeSHA256  string
		VerifiedAt, ValidUntil time.Time
	}{"DiskGrowthResizeVerifiedV1", backupHash(j.records["outcome"].data), now, observation.validUntil}) != nil {
		return fail()
	}
	return diskGrowthResizeConfirmation{journal: j, observation: observation}, nil
}
