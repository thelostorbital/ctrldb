// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// maxDiskGrowthAdmissionBytes bounds the combined admission, which carries the
// whole current cost evidence. With Google's live price catalog that is about
// 160 KB (live attempt 186, 30 Dec 2026, refused at the former 128 KB); the
// journal record that keeps it may be 8 MB.
const maxDiskGrowthAdmissionBytes = 2 << 20

type growthExecutionReads struct {
	cloud func(context.Context) (diskGrowthCloudAdmission, error)
	// credential issues the host credential right after the cloud admission
	// and before the guest reads that use it.
	credential func(context.Context, diskGrowthCloudAdmission) error
	guest      func(context.Context) (diskGrowthGuestInspection, error)
	quiescence func(context.Context) (diskGrowthQuiescenceInspection, error)
}

// Cost admission covers the exact approved forecast and observed resource
// floors; it is not a guarantee of unknown future workload or provider bills.
// Continuous ownership and final cloud capacity are enforced by the journal.
func observeDiskGrowthExecutionAdmission(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, clock func() time.Time, ttl time.Duration, read growthExecutionReads) ([]byte, time.Time, error) {
	// Refusals are numbered in source order ("execution admission step N").
	fail := func(step int) ([]byte, time.Time, error) {
		return nil, time.Time{}, refusalError{errDiskResize, fmt.Sprintf("execution admission step %d", step)}
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime || read.cloud == nil || read.credential == nil || read.guest == nil || read.quiescence == nil {
		return fail(1)
	}
	started := clock().UTC()
	if !b.matchesApproval(a, started) {
		return fail(2)
	}
	until := started.Add(ttl)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	cloud, err := read.cloud(ctx)
	now := clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !now.Before(until) || cloud.observedAt.Before(started) || !cloud.matches(b, a, now) {
		return fail(3)
	}
	if cloud.validUntil.Before(until) {
		until = cloud.validUntil
	}
	if err := read.credential(ctx, cloud); err != nil || ctx.Err() != nil {
		return fail(4)
	}
	if now = clock().UTC(); !now.Before(until) || !cloud.matches(b, a, now) {
		return fail(5)
	}
	guest, err := read.guest(ctx)
	finished := clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(until) || guest.observedAt.Before(started) || !guest.matches(b, a, finished) || !cloud.matches(b, a, finished) {
		return fail(6)
	}
	if guest.validUntil.Before(until) {
		until = guest.validUntil
	}
	quiescence, err := read.quiescence(ctx)
	observed := clock().UTC()
	if err != nil || ctx.Err() != nil || observed.Before(finished) || !observed.Before(until) || quiescence.observedAt.Before(started) || !quiescence.matches(b, a, observed) || !guest.matches(b, a, observed) || !cloud.matches(b, a, observed) {
		return fail(7)
	}
	finished = observed
	if quiescence.validUntil.Before(until) {
		until = quiescence.validUntil
	}
	document, err := json.Marshal(struct {
		Schema, ApprovalSHA256, SourceSHA256, RecoveryRecordsSHA256 string
		Cloud, Guest, Quiescence                                    json.RawMessage
		ObservedAt, CompletedAt, ValidUntil                         time.Time
	}{"DiskGrowthExecutionAdmissionV1", a.Scope().EnvelopeSHA256, b.sourceSHA, b.recoveryRecordsSHA, cloud.JSON(), guest.JSON(), quiescence.JSON(), started, finished, until})
	final := clock().UTC()
	if err != nil || len(document) > maxDiskGrowthAdmissionBytes || ctx.Err() != nil || final.Before(finished) || !final.Before(until) || !cloud.matches(b, a, final) || !guest.matches(b, a, final) || !quiescence.matches(b, a, final) {
		return fail(8)
	}
	return document, until, nil
}

type diskGrowthExecutionGate struct {
	mu                 sync.Mutex
	consumed           bool
	client             *ReadClient
	basis              *diskGrowthBasis
	approval           control.DeploymentApproval
	monthly, increment []byte
	issue              func(context.Context, diskGrowthCloudAdmission) (diskGrowthCredential, error)
	credential         diskGrowthCredential
	// issueFailure is a failed issue's error, reported in place of the
	// generic resize refusal it caused.
	issueFailure error
	cloud        diskGrowthCloudAdmission
	guest        diskGrowthGuestInspection
	quiescence   diskGrowthQuiescenceInspection
	admission    []byte
}

// issue must be the controller's journaled certificate stage; the gate calls
// it once, after its cloud admission. This capability is process-local and
// cannot be reconstructed from receipt JSON.
func newDiskGrowthExecutionGate(c *ReadClient, b *diskGrowthBasis, a control.DeploymentApproval, monthly, increment []byte, issue func(context.Context, diskGrowthCloudAdmission) (diskGrowthCredential, error)) (*diskGrowthExecutionGate, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || c.evidenceTTL > observation.MaxEvidenceLifetime || issue == nil {
		return nil, errDiskResize
	}
	if _, err := approvedGrowthWorkload(b, a, monthly, increment, c.clock().UTC()); err != nil {
		return nil, errDiskResize
	}
	return &diskGrowthExecutionGate{client: c, basis: b, approval: a, monthly: bytes.Clone(monthly), increment: bytes.Clone(increment), issue: issue}, nil
}

// failure is the issue error, if issuing the credential failed.
func (g *diskGrowthExecutionGate) failure() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.issueFailure
}
func (g *diskGrowthExecutionGate) revalidateDiskGrowth(ctx context.Context, a control.DeploymentApproval) ([]byte, time.Time, error) {
	if g == nil {
		return nil, time.Time{}, errDiskResize
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.consumed {
		return nil, time.Time{}, errDiskResize
	}
	g.consumed = true
	if a.Scope() != g.approval.Scope() || !bytes.Equal(a.JSON(), g.approval.JSON()) || g.client == nil || g.client.clock == nil || g.issue == nil {
		return nil, time.Time{}, errDiskResize
	}
	var cloud diskGrowthCloudAdmission
	var guest diskGrowthGuestInspection
	var quiescence diskGrowthQuiescenceInspection
	receipt, until, err := observeDiskGrowthExecutionAdmission(ctx, g.basis, a, g.client.clock, g.client.evidenceTTL, growthExecutionReads{
		cloud: func(ctx context.Context) (diskGrowthCloudAdmission, error) {
			var err error
			cloud, err = g.client.readDiskGrowthCloudAdmission(ctx, g.basis, a, g.monthly, g.increment)
			return cloud, err
		},
		credential: func(ctx context.Context, admitted diskGrowthCloudAdmission) error {
			issued, err := g.issue(ctx, admitted)
			if err != nil {
				g.issueFailure = err
				return err
			}
			now := g.client.clock().UTC()
			if !issued.matches(g.basis, a, now) || issued.access.HostKey == nil || issued.access.Signer == nil {
				return errDiskResize
			}
			if _, _, err := growthGuestRequest(g.basis, a, issued.access.ExpiresAt, now); err != nil {
				return errDiskResize
			}
			g.credential = issued
			return nil
		},
		guest: func(ctx context.Context) (diskGrowthGuestInspection, error) {
			if !g.credential.matches(g.basis, a, g.client.clock().UTC()) {
				return diskGrowthGuestInspection{}, errDiskResize
			}
			var err error
			guest, err = g.client.readDiskGrowthGuest(ctx, g.basis, a, g.credential.access)
			return guest, err
		},
		quiescence: func(ctx context.Context) (diskGrowthQuiescenceInspection, error) {
			if !g.credential.matches(g.basis, a, g.client.clock().UTC()) {
				return diskGrowthQuiescenceInspection{}, errDiskResize
			}
			var err error
			quiescence, err = g.client.readDiskGrowthQuiescence(ctx, g.basis, a, g.credential.access)
			return quiescence, err
		},
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	if !g.credential.matches(g.basis, a, g.client.clock().UTC()) {
		return nil, time.Time{}, refusalError{errDiskResize, "execution admission credential expired"}
	}
	g.cloud, g.guest, g.quiescence, g.admission = cloud, guest, quiescence, bytes.Clone(receipt)
	return receipt, until, nil
}

var _ diskGrowthRevalidator = (*diskGrowthExecutionGate)(nil)
