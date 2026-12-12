// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

type diskGrowthFilesystemJournal struct {
	*deploymentWriteJournalFiles
	mu       sync.Mutex
	basis    *diskGrowthBasis
	approval control.DeploymentApproval
	resize   diskGrowthResizeConfirmation
	gate     *diskGrowthExecutionGate
	// credential is the filesystem step's own certificate, issued after the
	// resize was confirmed (owner decision 2026-12-06).
	credential     diskGrowthCredential
	request        hosttransport.VolumeGrowthRequest
	started, until time.Time
	consumed       bool
}

type diskGrowthFilesystemCompletion struct {
	journal    *diskGrowthFilesystemJournal
	receipt    hosttransport.VolumeGrowthReceipt
	verifiedAt time.Time
}

func prepareDiskGrowthFilesystemJournal(directory control.StateDirectory, b *diskGrowthBasis, a control.DeploymentApproval, resized diskGrowthResizeConfirmation, credential diskGrowthCredential, at time.Time) (*diskGrowthFilesystemJournal, error) {
	fail := func() (*diskGrowthFilesystemJournal, error) { return nil, errDiskResize }
	if !iamValidUTC(at) || !resized.durable(b, a, at) || credential.journal == nil || credential.journal.stage != "filesystem" || !credential.matches(b, a, at) {
		return fail()
	}
	gate := resized.journal.growthGate
	if gate == nil || !gate.consumed || gate.basis != b || gate.approval.Scope() != a.Scope() || len(gate.admission) == 0 {
		return fail()
	}
	// The request differs from the inspected one only in its expiry, which
	// follows the filesystem step's own certificate.
	request, _, err := growthGuestRequest(b, a, credential.access.ExpiresAt, at)
	inspected := gate.guest.request
	inspected.ExpiresAt = request.ExpiresAt
	if err != nil || request != inspected {
		return fail()
	}
	until := credential.access.ExpiresAt
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	if !at.Before(until) {
		return fail()
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	j := &diskGrowthFilesystemJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-disk-growth-" + a.Scope().OperationID + "-filesystem", records: map[string]deploymentLockJournalFile{}}, basis: b, approval: a, resize: resized, gate: gate, credential: credential, request: request, started: at, until: until}
	if !j.absent("intent", "admission", "dispatch", "receipt", "outcome", "readback", "verified") {
		return fail()
	}
	if j.write("intent", struct {
		Schema, ApprovalSHA256, SourceSHA256, ResizeSHA256, ExecutionAdmissionSHA256 string
		Request                                                                      hosttransport.VolumeGrowthRequest
		StartedAt, ValidUntil                                                        time.Time
	}{"DiskGrowthFilesystemIntentV1", a.Scope().EnvelopeSHA256, b.sourceSHA, backupHash(resized.journal.records["verified"].data), backupHash(gate.admission), request, at, until}) != nil {
		return fail()
	}
	return j, nil
}
func (j *diskGrowthFilesystemJournal) absent(kinds ...string) bool {
	for _, kind := range kinds {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}
func (j *diskGrowthFilesystemJournal) current(now time.Time) bool {
	return j.lapsed(now) == ""
}

// lapsed names, in fixed text, the first check that no longer holds at now
// ("" when all hold).
func (j *diskGrowthFilesystemJournal) lapsed(now time.Time) string {
	switch {
	case j == nil:
		return "journal"
	case now.Before(j.started) || !now.Before(j.until):
		return "filesystem window"
	case !j.unchanged():
		return "records changed"
	case !j.resize.durable(j.basis, j.approval, now):
		return "resize confirmation"
	case !j.credential.matches(j.basis, j.approval, now):
		return "host credential"
	}
	return ""
}

type growthFilesystemCalls struct {
	login    func(context.Context) (diskGrowthLoginAdmission, error)
	profile  func(context.Context) (OSLoginIdentity, error)
	pin      func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error)
	capacity func(context.Context) (HostDiskCapacityBinding, error)
	connect  func(context.Context) (net.Conn, error)
}

type growthFilesystemRun struct {
	journal  *diskGrowthFilesystemJournal
	owner    *control.DeploymentOwnership
	clock    func() time.Time
	calls    growthFilesystemCalls
	last     time.Time
	login    diskGrowthLoginAdmission
	profile  OSLoginIdentity
	pin      BootstrapHostKeyObservation
	capacity HostDiskCapacityBinding
	dispatch *hosttransport.VolumeGrowthReview
	active   bool
	// refused names the first refusing step (fixed text).
	refused string
}

// refuse records the first refusing step, with the lapsed check if any.
func (s *growthFilesystemRun) refuse(step int) error {
	if s.refused == "" {
		s.refused = fmt.Sprintf("filesystem step %d", step)
		if lapsed := s.journal.lapsed(s.clock().UTC()); lapsed != "" {
			s.refused += " > " + lapsed + " lapsed"
		}
	}
	return errDiskResize
}

func (s *growthFilesystemRun) current(ctx context.Context) bool {
	now := s.clock().UTC()
	ok := ctx.Err() == nil && !now.Before(s.last) && s.journal.current(now)
	s.last = now
	return ok
}
func (s *growthFilesystemRun) fresh(ctx context.Context) bool {
	if !s.current(ctx) {
		return false
	}
	j := s.journal
	_, target, err := growthGuestRequest(j.basis, j.approval, j.request.ExpiresAt, s.last)
	return err == nil && s.login.matches(j.basis, j.approval, s.last) && s.profile.FreshFor(target.Account, target.Project, s.last) && s.profile.Username() == j.credential.access.User && s.pin.FreshFor(target, s.last) && s.capacity.Matches(j.resize.journal.host, j.resize.journal.boot, HostDiskCapacity{j.resize.journal.target.NewSizeGiB, j.resize.journal.oldData.Type}, s.last)
}
func (s *growthFilesystemRun) refresh(ctx context.Context) error {
	if !s.current(ctx) {
		return s.refuse(1)
	}
	started := s.last
	j := s.journal
	var err error
	s.login, err = s.calls.login(ctx)
	if err != nil || !s.current(ctx) || s.login.observedAt.Before(started) || !s.login.matches(j.basis, j.approval, s.last) {
		return s.refuse(2)
	}
	s.profile, err = s.calls.profile(ctx)
	if err != nil || !s.current(ctx) || s.profile.observedAt.Before(started) {
		return s.refuse(3)
	}
	_, target, err := growthGuestRequest(j.basis, j.approval, j.request.ExpiresAt, s.last)
	if err != nil {
		return s.refuse(4)
	}
	s.pin, err = s.calls.pin(ctx, target)
	if err != nil || !s.current(ctx) || s.pin.observedAt.Before(started) {
		return s.refuse(5)
	}
	key, err := s.pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), j.credential.access.HostKey.Marshal()) {
		return s.refuse(6)
	}
	s.capacity, err = s.calls.capacity(ctx)
	if err != nil || !s.current(ctx) || s.capacity.Attachment().ObservedAt().Before(started) || !s.fresh(ctx) {
		return s.refuse(7)
	}
	return nil
}
func (s *growthFilesystemRun) connect(ctx context.Context) (net.Conn, error) {
	if !s.fresh(ctx) {
		return nil, s.refuse(101)
	}
	conn, err := s.calls.connect(ctx)
	if err != nil || conn == nil || !s.fresh(ctx) {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, s.refuse(102)
	}
	return conn, nil
}
func (s *growthFilesystemRun) BeforeVolumeGrowth(ctx context.Context, r hosttransport.VolumeGrowthReview) error {
	j := s.journal
	if !s.active || s.dispatch != nil || r.Request != j.request || !storageSHA256Pattern.MatchString(r.ProgramSHA256) || !s.fresh(ctx) || !j.absent("dispatch", "receipt", "outcome", "readback", "verified") {
		return s.refuse(8)
	}
	if _, err := s.owner.Observe(ctx); err != nil || !s.fresh(ctx) {
		return s.refuse(9)
	}
	if j.write("dispatch", r) != nil {
		return s.refuse(10)
	}
	s.dispatch = &r
	if !s.fresh(ctx) {
		return s.refuse(11)
	}
	return nil
}
func (s *growthFilesystemRun) RecordVolumeGrowthResult(_ context.Context, r hosttransport.VolumeGrowthReview, receipt hosttransport.VolumeGrowthReceipt) error {
	if !s.active || s.dispatch == nil || *s.dispatch != r || r.Request != s.journal.request {
		return s.refuse(12)
	}
	// Transport has checked the response. Preserve it even if authority expired
	// during execution; recording a result does not authorize another command.
	return s.journal.write("receipt", receipt)
}

// The same credential, approval, cloud admission and original resize journal
// span both commands. A new pinned connection verifies the result; no failure
// silently retries the guest grow operation or claims overall completion.
func (j *diskGrowthFilesystemJournal) execute(ctx context.Context, owner *control.DeploymentOwnership, clock func() time.Time, calls growthFilesystemCalls) (diskGrowthFilesystemCompletion, error) {
	fail := func() (diskGrowthFilesystemCompletion, error) { return diskGrowthFilesystemCompletion{}, errDiskResize }
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail()
	}
	j.consumed = true
	if ctx == nil || ctx.Err() != nil || owner == nil || clock == nil || calls.login == nil || calls.profile == nil || calls.pin == nil || calls.capacity == nil || calls.connect == nil || !j.current(clock().UTC()) || !j.absent("admission", "dispatch", "receipt", "outcome", "readback", "verified") {
		return fail()
	}
	s := &growthFilesystemRun{journal: j, owner: owner, clock: clock, calls: calls, last: clock().UTC(), active: true}
	defer func() { s.active = false }()
	var verified hosttransport.VolumeGrowthReceipt
	_, stageErr := control.DuringDiskGrowthStage(ctx, owner, j.approval, j.until, func(callCtx context.Context) error {
		if err := s.refresh(callCtx); err != nil {
			return err
		}
		if j.write("admission", struct {
			Schema, ProfileSHA256 string
			Login                 json.RawMessage
			Host                  HostDiskTarget
			Boot, Data            HostDiskCapacity
			ObservedAt            time.Time
		}{"DiskGrowthFilesystemAdmissionV1", s.profile.SHA256(), s.login.JSON(), j.resize.journal.host, s.capacity.Boot(), s.capacity.Data(), s.last}) != nil {
			return s.refuse(13)
		}
		conn, err := s.connect(callCtx)
		if err != nil {
			return err
		}
		outcome, growErr := hosttransport.GrowVolume(callCtx, conn, j.credential.access, j.request, s)
		if j.write("outcome", struct {
			Schema     string
			Outcome    hosttransport.VolumeGrowthOutcome
			Succeeded  bool
			RecordedAt time.Time
		}{"DiskGrowthFilesystemOutcomeV1", outcome, growErr == nil, clock().UTC()}) != nil {
			return s.refuse(14)
		}
		if growErr != nil || !outcome.DispatchAttempted || outcome.Receipt == nil || !s.fresh(callCtx) {
			return s.refuse(15)
		}
		if err := s.refresh(callCtx); err != nil {
			return err
		}
		conn, err = s.connect(callCtx)
		if err != nil {
			return err
		}
		verified, err = hosttransport.VerifyVolumeGrowth(callCtx, conn, j.credential.access, j.request, *outcome.Receipt)
		if j.write("readback", struct {
			Schema     string
			Receipt    hosttransport.VolumeGrowthReceipt
			Succeeded  bool
			RecordedAt time.Time
		}{"DiskGrowthFilesystemReadbackV1", verified, err == nil, clock().UTC()}) != nil {
			return s.refuse(16)
		}
		if err != nil || !s.fresh(callCtx) {
			return s.refuse(17)
		}
		return nil
	})
	if stageErr != nil || !s.fresh(ctx) {
		if s.refused == "" {
			if lapsed := j.lapsed(clock().UTC()); lapsed != "" {
				s.refused = "after stage > " + lapsed + " lapsed"
			}
		}
		if s.refused != "" {
			if owned := control.OwnedWorkFailure(stageErr); owned != "" {
				s.refused += "; " + owned
			}
			return diskGrowthFilesystemCompletion{}, refusalError{errDiskResize, s.refused}
		}
		return fail()
	}
	if j.write("verified", struct {
		Schema, ReadbackSHA256 string
		VerifiedAt             time.Time
	}{"DiskGrowthFilesystemVerifiedV1", backupHash(j.records["readback"].data), s.last}) != nil {
		return fail()
	}
	return diskGrowthFilesystemCompletion{j, verified, s.last}, nil
}

func (c *ReadClient) executeDiskGrowthFilesystem(ctx context.Context, j *diskGrowthFilesystemJournal, owner *control.DeploymentOwnership) (diskGrowthFilesystemCompletion, error) {
	if c == nil || c.boundary == nil || c.clock == nil || j == nil {
		return diskGrowthFilesystemCompletion{}, errDiskResize
	}
	s := j.basis.source
	return j.execute(ctx, owner, c.clock, growthFilesystemCalls{
		login: func(ctx context.Context) (diskGrowthLoginAdmission, error) {
			return c.readDiskGrowthLogin(ctx, j.basis, j.approval)
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: c.ObserveBootstrapHostKey,
		capacity: func(ctx context.Context) (HostDiskCapacityBinding, error) {
			return c.ObserveHostDiskCapacity(ctx, s.host)
		},
		connect: func(ctx context.Context) (net.Conn, error) {
			return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.host.Zone, s.host.Instance.Name}, j.request.ExpiresAt)
		},
	})
}

var _ hosttransport.VolumeGrowthRecorder = (*growthFilesystemRun)(nil)
