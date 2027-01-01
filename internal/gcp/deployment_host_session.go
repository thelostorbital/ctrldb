// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errDeploymentHostSession = errors.New("host initialization session incomplete; preserve original records and investigate; do not retry")

// Provider revalidation runs outside every ownership window. Inline gate calls
// only compare the current snapshot with its fixed expiry and fresh ownership;
// collection refreshes evidence at half of its configured lifetime.
type deploymentHostSession struct {
	access     *deploymentHostInstaller
	enrollment *deploymentHostEnrollment
	enrolled   []byte

	mu               sync.Mutex
	journalMu        sync.Mutex
	failed           bool
	admissionFailure string
	// protectionFailure names the latest failed protection observation
	// (storage, access or backup custody), cleared when that kind succeeds.
	protectionFailure string
	until             time.Time
	request           *hostoperation.Request
	preparation       *hostoperation.PreparedInitializationReview
	escrow            *EscrowReadinessObservation
	escrowWrite       *escrowWriteCheck
	escrowStep        int
	escrowChecks      []escrowWriteCheck
	storageStep       int
	storage           *PBMProtectionObservation
	custody           *backupCustodyCheck
	granted           *accessCustodyCheck
	readback          *accessCustodyCheck
	receipt           *hostoperation.PBMStorageReceipt
	budget            string
	issued            map[string][]byte
	verified          map[string][]byte
	wake              chan struct{}
}

func (s *deploymentHostSession) priorUnchanged() bool {
	if s == nil || s.enrollment == nil || !s.enrollment.priorUnchanged() || s.enrollment.access.journal == nil || !s.enrollment.access.journal.unchanged() {
		return false
	}
	return len(s.enrolled) != 0 && bytes.Equal(s.enrollment.access.journal.records["verified"].data, s.enrolled)
}

// runHostSession starts the enrolled runner over a fresh authenticated stream
// and drives initialization and protection under the original owner. Any end
// poisons this provider; no claim is cleared and ownership is not released.
func (r *approvedDeploymentPrerequisites) runHostSession(ctx context.Context) (progress control.DeploymentHostSessionProgress, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.HostEnrollment) == 0 {
		return progress, errDeploymentHostSession
	}
	p := r.provider
	p.mu.Lock()
	e := p.hostEnrollment
	if p.failed || p.hostSession != nil || p.phase != "host-enrolled" || e == nil || e.controllerKey == nil || p.escrow == nil || p.backup == nil || len(p.backup.deny) != 2 {
		p.mu.Unlock()
		return progress, errDeploymentHostSession
	}
	s := &deploymentHostSession{access: &deploymentHostInstaller{p: p, env: p, host: p.hostInstaller.host, pin: p.hostInstaller.pin, inputs: p.hostInstaller.inputs}, enrollment: e, enrolled: bytes.Clone(r.HostEnrollment), issued: map[string][]byte{}, verified: map[string][]byte{}, wake: make(chan struct{}, 1)}
	p.hostSession = s
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	if !s.priorUnchanged() || !bytes.Equal(e.access.journal.records["verified"].data, r.HostEnrollment) {
		return progress, errDeploymentHostSession
	}
	c, a := p.owner.store.read, s.access
	approval := p.owner.storage.gate.approval
	// The runner and stream share the enrolled expiry; authentication still uses
	// a separately issued short-lived certificate checked at connection time.
	a.deadline = e.expires
	if approval.ValidUntil().Before(a.deadline) {
		a.deadline = approval.ValidUntil()
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return progress, err
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	a.requestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	directory := p.owner.storage.gate.journal.directory
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return progress, errDeploymentHostSession
	}
	a.journal = &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-session-" + approval.Scope().OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "outcome"} {
		if _, err := os.Lstat(a.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return progress, errDeploymentHostSession
		}
	}
	if err := a.journal.write("intent", struct {
		Schema, EnrollmentSHA256 string
		ExpiresAt                time.Time
	}{"DeploymentHostSessionIntentV1", backupHash(r.HostEnrollment), a.deadline}); err != nil {
		return progress, err
	}
	if err := s.refresh(ctx); err != nil {
		return progress, err
	}
	if err := a.authorize(ctx); err != nil {
		return progress, err
	}
	access := a.request.SSH
	access.ExpiresAt, access.SessionKeySHA256 = a.deadline.Truncate(time.Second), backupHash(e.public)
	if err := s.refresh(ctx); err != nil {
		return progress, err
	}
	conn, err := c.boundary.startIAP(ctx, iapTarget{a.inputs.Account, a.inputs.Project, a.inputs.Zone, a.inputs.Instance}, access.ExpiresAt)
	if err != nil {
		return progress, err
	}
	stream, err := hosttransport.Open(ctx, conn, access)
	if err != nil {
		return progress, err
	}
	sessionCtx, cancel := context.WithDeadline(ctx, access.ExpiresAt)
	defer cancel()
	// Ending the session stops collection, but it must not interrupt an
	// admission refresh already in flight: a cancelled revalidation poisons
	// this provider, so a completed session would be refused afterwards. Only
	// a failed session or the caller's cancellation aborts a running refresh;
	// otherwise it finishes within its own snapshot deadline.
	refreshCtx, abortRefresh := context.WithCancel(ctx)
	defer abortRefresh()
	collected := make(chan struct{})
	go func() { defer close(collected); s.collect(sessionCtx, refreshCtx) }()
	// PITR objects are read back only from the original home bucket, with a
	// fixed per-object cap so a corrupt listing cannot force unbounded reads.
	p.mu.Lock()
	home, homeErr := p.denyRequest(BackupHome, "")
	bucket := p.backup.buckets[BackupHome]
	p.mu.Unlock()
	if homeErr != nil {
		_ = stream.Close()
		return progress, homeErr
	}
	verifier, err := c.NewPITRByteVerifier(a.inputs.Account, home, bucket, 64<<20)
	if err != nil {
		_ = stream.Close()
		return progress, err
	}
	key := e.controllerKey()
	progress, err = control.RunDeploymentHostSession(sessionCtx, control.DeploymentHostSessionOptions{Owner: p.owner.binding, RunnerInput: e.runner, ControllerKey: key, Directory: directory, Gate: s, Clock: c.clock, Stream: stream, PITR: verifier})
	// The session closed its stream; reap the tunnel to record how it ended.
	_ = conn.Close()
	progress.TunnelExit = conn.exitSummary()
	if err != nil {
		abortRefresh()
	}
	cancel()
	<-collected
	if err != nil {
		progress.ProviderAdmissionFailure = s.admissionFailure
		progress.ProtectionObservationFailure = s.protectionFailure
	}
	outcomeErr := a.journal.write("outcome", struct {
		Schema   string
		Progress control.DeploymentHostSessionProgress
		Verified map[string][]byte
	}{"DeploymentHostSessionOutcomeV1", progress, s.verified})
	if err != nil {
		return progress, err
	}
	if outcomeErr != nil || !s.escrowWrite.valid() || !progress.Activated || !progress.PITRBytesRecorded || progress.ProtectionCompleted != len(s.commandKinds()) {
		return progress, errDeploymentHostSession
	}
	// Activation is a milestone, not closure: ownership is still held until
	// terminal quiescence and release are verified separately.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.phase != "host-enrolled" {
		return progress, errDeploymentHostSession
	}
	p.phase = "host-activated"
	return progress, nil
}

// refresh performs the full original-custody provider revalidation. It writes
// the shared preparation-admission record and is the only source of expiry.
func (s *deploymentHostSession) refresh(ctx context.Context) error {
	// Admission and protection collection run independently, but both append
	// to the session journal. Keep its in-memory records and custody checks
	// serialized throughout revalidation.
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	until, err := s.access.revalidateUntil(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || ctx.Err() != nil || s.failed || !s.access.p.owner.store.read.clock().UTC().Before(until) {
		if s.admissionFailure == "" {
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				// The refresh outlasted the snapshot it was renewing.
				s.admissionFailure = "renewal-deadline"
			case ctx.Err() != nil:
				s.admissionFailure = "renewal-canceled"
			case err != nil:
				s.admissionFailure = "renewal-revalidation"
			case s.failed:
				s.admissionFailure = "renewal-session-state"
			default:
				s.admissionFailure = "renewal-expiry"
			}
		}
		s.failed, s.until = true, time.Time{}
		return errDeploymentHostSession
	}
	s.until = until
	stage := fmt.Sprintf("host-session-%d", s.access.revalidations)
	s.budget = backupHash(s.access.journal.records[stage].data)
	return nil
}

// collect keeps admission renewal independent of potentially slow protection
// reads. Both workers are stopped and joined before the outcome is recorded.
// ctx ends both loops; refreshCtx alone bounds an admission refresh already
// running, which completes (or fails on its own deadline) before the join.
func (s *deploymentHostSession) collect(ctx, refreshCtx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		defer cancel()
		s.maintainAdmission(ctx, refreshCtx)
	}()
	s.collectProtection(ctx)
	cancel()
	<-renewed
}

// maintainAdmission refreshes at half the evidence lifetime, even while a
// protection read is pending. A failed refresh clears the snapshot; the prior
// expiry remains authoritative throughout the read and bounds its execution.
// ctx stops the loop between refreshes; refreshCtx bounds a running refresh.
func (s *deploymentHostSession) maintainAdmission(ctx, refreshCtx context.Context) {
	clock := s.access.p.owner.store.read.clock
	// The admission this loop renews is bounded by the lock lease (five minutes)
	// as well as by the evidence lifetime (ten minutes since 3 Dec 2026). Half
	// the evidence lifetime then equals the whole lease-bound window, so the
	// loop refreshed back to back and held the provider mutex almost all the
	// time. Use half of whichever bound is shorter.
	margin := min(s.access.p.owner.store.read.evidenceTTL, control.EnvironmentLockLease) / 2
	for ctx.Err() == nil {
		s.mu.Lock()
		until, failed := s.until, s.failed
		s.mu.Unlock()
		if failed {
			return
		}
		if !s.access.deadline.IsZero() && until.Equal(s.access.deadline) {
			// The current verified evidence already covers the rest of this
			// bounded session. Refreshing inside the margin cannot extend it
			// and would spin until the revalidation limit is exhausted.
			// Consumption still checks the unchanged expiry and fresh owner.
			timer := time.NewTimer(max(0, until.Sub(clock().UTC())))
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
			return
		}
		wait := until.Add(-margin).Sub(clock().UTC())
		if wait > 0 {
			timer := time.NewTimer(min(wait, 10*time.Second))
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		bounded, cancel := context.WithDeadline(refreshCtx, until)
		err := s.refresh(bounded)
		cancel()
		if err != nil {
			return
		}
	}
}

func (s *deploymentHostSession) collectProtection(ctx context.Context) {
	clock := s.access.p.owner.store.read.clock
	// Protection includes host bindings capped below the general evidence TTL.
	// A margin based on that larger TTL can exceed their entire lifetime.
	protectionMargin := min(s.access.p.owner.store.read.evidenceTTL, hostBindingMaxLifetime) / 2
	for ctx.Err() == nil {
		s.mu.Lock()
		request, failed := s.request, s.failed
		escrowKey := s.protectionKey("escrow")
		needEscrow := request != nil && s.escrow == nil && s.escrowStep < len(hostoperation.EscrowSteps()) && len(s.issued[escrowKey]) == 0
		escrowStale := s.escrow != nil && s.escrowStep < len(hostoperation.EscrowSteps()) && len(s.issued[escrowKey]) == 0 && !clock().UTC().Before(s.escrow.ValidUntil().Add(-protectionMargin))
		s.mu.Unlock()
		if failed {
			return
		}
		s.mu.Lock()
		escrowDone, storageDone := s.escrowStep == len(hostoperation.EscrowSteps()), len(s.verified["storage"]) != 0
		needEscrowReadback := request != nil && !escrowDone && len(s.verified[escrowKey]) != 0
		storageKey := s.protectionKey("storage")
		needStorage := len(s.issued[storageKey]) == 0 && request != nil && escrowDone && s.escrowWrite != nil && !storageDone && (s.storage == nil || !clock().UTC().Before(s.storage.ValidUntil().Add(-protectionMargin)))
		accessDone := len(s.verified["access"]) != 0
		recovered := s.access.p.recovery == nil || len(s.verified["recover-accounts"]) != 0
		needGrant := request != nil && storageDone && recovered && !accessDone && len(s.issued["access"]) == 0
		needReadback := request != nil && accessDone && s.readback == nil
		needCustody := request != nil && accessDone && s.readback != nil && len(s.issued["backup"]) == 0
		var accessReceipt *hostoperation.AccessReceipt
		if needReadback {
			var r hostoperation.AccessReceipt
			if json.Unmarshal(s.verified["access"], &r) == nil {
				accessReceipt = &r
			}
		}
		s.mu.Unlock()
		if needEscrowReadback {
			observation, err := s.observeEscrowProgress(ctx)
			if err != nil {
				// Re-read only: an uncertain host write is never repeated.
				s.pause(ctx, 15*time.Second)
				continue
			}
			s.journalMu.Lock()
			journalKey := "escrow-step-" + hostoperation.EscrowSteps()[s.escrowStep]
			if s.escrowStep == 4 {
				journalKey = "escrow-versions"
			}
			journalErr := s.access.journal.write(journalKey, json.RawMessage(observation.data))
			retained := journalErr == nil && observation.retainKey(s.access.journal, journalKey)
			s.journalMu.Unlock()
			if !retained {
				s.mu.Lock()
				s.failed = true
				s.mu.Unlock()
				return
			}
			s.mu.Lock()
			s.escrowChecks = append(s.escrowChecks, observation)
			s.escrowStep++
			if s.escrowStep == len(hostoperation.EscrowSteps()) {
				s.escrowWrite = &observation
			} else {
				s.escrow = nil
			}
			s.mu.Unlock()
			continue
		}
		if needGrant || needReadback {
			if needReadback && accessReceipt == nil {
				return
			}
			check, err := s.observeAccess(ctx, accessReceipt)
			s.mu.Lock()
			s.recordProtectionObservation(ctx, "access", err)
			if needGrant {
				s.granted = nil
				if err == nil {
					s.granted = &check
				}
			} else if err == nil {
				s.readback = &check
			}
			s.mu.Unlock()
			// An access permit must be dispatched within 30 seconds of its observation.
			s.pause(ctx, 2*time.Second)
			continue
		}
		if needStorage {
			observation, err := s.observeStorage(ctx, *request)
			s.mu.Lock()
			if s.protectionKey("storage") == storageKey && len(s.issued[storageKey]) == 0 {
				s.storage = nil
				if err == nil {
					s.storage = &observation
					s.clearProtectionFailure("storage")
				} else if ctx.Err() == nil {
					// Final cancellation must not replace an earlier failed read.
					s.protectionFailure = "storage-" + pbmObservationFailureStage(err)
				}
			}
			s.mu.Unlock()
			if err != nil {
				s.pause(ctx, 15*time.Second)
			}
			continue
		}
		if needCustody {
			check, err := s.observeCustody(ctx)
			s.mu.Lock()
			s.recordProtectionObservation(ctx, "custody", err)
			s.custody = nil
			if err == nil {
				s.custody = &check
			}
			s.mu.Unlock()
			// A backup permit lives at most 30 seconds from its observation, so
			// custody is rechecked continuously while that permit is pending.
			s.pause(ctx, 2*time.Second)
			continue
		}
		if needEscrow || escrowStale {
			observation, err := s.observeEscrow(ctx, *request)
			s.mu.Lock()
			// Issuance can race a refresh. Preserve the source observation of
			// an already issued permit until that step has been read back.
			if s.protectionKey("escrow") == escrowKey && len(s.issued[escrowKey]) == 0 {
				if err != nil {
					s.escrow = nil
				} else {
					s.escrow = &observation
				}
			}
			s.mu.Unlock()
			if err != nil {
				s.pause(ctx, 15*time.Second)
			}
			continue
		}
		timer := time.NewTimer(10 * time.Second)
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// recordProtectionObservation keeps the fixed name of a failed access or
// custody check (its step, and a deadline or read kind) for the session
// outcome; s.mu is held. Final cancellation keeps an earlier failure.
func (s *deploymentHostSession) recordProtectionObservation(ctx context.Context, kind string, err error) {
	if err == nil {
		s.clearProtectionFailure(kind)
		return
	}
	if ctx.Err() == nil {
		s.protectionFailure = refusalStage(kind, err)
	}
}

func (s *deploymentHostSession) clearProtectionFailure(kind string) {
	if strings.HasPrefix(s.protectionFailure, kind+"-") || strings.HasPrefix(s.protectionFailure, kind+" ") {
		s.protectionFailure = ""
	}
}

// commandKinds is the order the enrolled host is served.
func (s *deploymentHostSession) commandKinds() []string {
	if s.access.p.recovery != nil {
		return hostoperation.RecoveryKinds()
	}
	return hostoperation.ProtectionKinds()
}

func (s *deploymentHostSession) pause(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-s.wake:
	case <-timer.C:
	}
}

// backupCustodyCheck is a short recheck of the original protected storage: both
// buckets' settings and direct policies, both deny policies and tag bindings.
type backupCustodyCheck struct {
	digest     string
	observedAt time.Time
}

func (s *deploymentHostSession) observeCustody(ctx context.Context) (backupCustodyCheck, error) {
	p := s.access.p
	c := p.owner.store.read
	p.mu.Lock()
	defer p.mu.Unlock()
	// Dated once the provider mutex is held (still before the first read):
	// waiting for an admission refresh must not use up the 20-second window.
	started := c.clock().UTC()
	if p.backup == nil || len(p.backup.deny) != 2 {
		return backupCustodyCheck{}, stagedStep("custody", 1, errDeploymentHostSession)
	}
	common := commandContext{account: s.access.inputs.Account, project: s.access.inputs.Project, projectNumber: p.backup.number, zone: s.access.inputs.Zone}
	// The two buckets are read concurrently, one step at a time: each class
	// is about six provider reads, and at live speed (about 1.5 s per read)
	// the two classes read in sequence took the whole 20-second window
	// (live-timings run a50ee1cb). Both classes finish a step before either
	// starts the next, so a rejection still stops every later read. Every read,
	// comparison and the window are unchanged.
	classes := []string{BackupHome, BackupDR}
	type classCheck struct {
		settings json.RawMessage
		request  BackupDenyRequest
		digest   string
		deny     BackupDenyObservation
		tags     BackupTagObservation
	}
	checks := make([]classCheck, len(classes))
	both := func(step func(string, *classCheck) error) error {
		errs := make([]error, len(classes))
		var wg sync.WaitGroup
		for i, class := range classes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = step(class, &checks[i])
			}()
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				return err
			}
		}
		return nil
	}
	steps := []func(string, *classCheck) error{
		func(class string, k *classCheck) error {
			settings, err := p.readOriginalBackupBucket(ctx, common, class)
			if err != nil {
				return stagedStep("custody "+class, 2, err)
			}
			request, err := p.denyRequest(class, "")
			if err != nil {
				return stagedStep("custody "+class, 3, err)
			}
			k.settings, k.request = settings, request
			return nil
		},
		func(class string, k *classCheck) error {
			raw, err := c.readBackupBucketPolicy(ctx, common, p.backup.buckets[class].Identity.Name)
			if err != nil {
				return stagedStep("custody "+class, 4, err)
			}
			etag, digest, err := compareBackupIAM(raw, k.request)
			if err != nil || etag != p.backup.iam[class] {
				return stagedStep("custody "+class, 5, errDeploymentHostSession)
			}
			k.digest = digest
			return nil
		},
		func(class string, k *classCheck) error {
			policy, err := RenderBackupDenyPolicy(k.request)
			if err != nil {
				return stagedStep("custody "+class, 6, err)
			}
			raw, err := c.readCustodyDenyPolicy(ctx, common, k.request.PolicyID)
			if err != nil {
				return stagedStep("custody "+class, 7, err)
			}
			deny, err := policy.Compare(raw, p.backup.deny[class], c.clock().UTC())
			if err != nil {
				return stagedStep("custody "+class, 8, err)
			}
			k.deny = deny
			return nil
		},
		func(class string, k *classCheck) error {
			tags, err := c.observeBackupTags(ctx, common, k.request)
			if err != nil {
				return stagedStep("custody "+class, 9, err)
			}
			k.tags = tags
			return nil
		},
	}
	for _, step := range steps {
		if err := both(step); err != nil {
			return backupCustodyCheck{}, err
		}
	}
	parts := make([]json.RawMessage, 0, len(classes))
	for i, class := range classes {
		k := checks[i]
		part, _ := json.Marshal(struct {
			Class, IAM, Deny, Tags string
			Settings               json.RawMessage
		}{class, k.digest, k.deny.PolicySHA256, k.tags.SHA256, k.settings})
		parts = append(parts, part)
	}
	raw, _ := json.Marshal(parts)
	if ctx.Err() != nil {
		return backupCustodyCheck{}, stagedStep("custody", 10, ctx.Err())
	}
	if !c.clock().UTC().Before(started.Add(20 * time.Second)) {
		return backupCustodyCheck{}, refusalError{errDeploymentHostSession, "custody step 11 (20-second window)"}
	}
	return backupCustodyCheck{digest: backupHash(raw), observedAt: started}, nil
}

func (s *deploymentHostSession) observeStorage(ctx context.Context, request hostoperation.Request) (PBMProtectionObservation, error) {
	p := s.access.p
	p.mu.Lock()
	target, _, err := p.hostSessionTargets(s.access.inputs.Account)
	var configuration BackupConfigurationRequest
	if err == nil && p.backup != nil && len(p.backup.deny) == 2 {
		home, homeErr := p.denyRequest(BackupHome, "")
		dr, drErr := p.denyRequest(BackupDR, "")
		err = errors.Join(homeErr, drErr)
		configuration = BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: p.backup.buckets[BackupHome], DRBucket: p.backup.buckets[BackupDR], HomePolicyUID: p.backup.deny[BackupHome], DRPolicyUID: p.backup.deny[BackupDR]}
	} else if err == nil {
		err = errDeploymentHostSession
	}
	p.mu.Unlock()
	if err != nil {
		return PBMProtectionObservation{}, err
	}
	return p.owner.store.read.ObservePBMProtection(ctx, s.access.inputs.Account, configuration, target, request)
}

func (s *deploymentHostSession) observeEscrow(ctx context.Context, request hostoperation.Request) (EscrowReadinessObservation, error) {
	p := s.access.p
	p.mu.Lock()
	target, writer, err := p.hostSessionTargets(s.access.inputs.Account)
	sinks := p.escrow.Sinks()
	configuration := p.escrow.configuration
	p.mu.Unlock()
	if err != nil {
		return EscrowReadinessObservation{}, err
	}
	return p.owner.store.read.ObserveEscrowReadiness(ctx, s.access.inputs.Account, EscrowReadinessRequest{Configuration: configuration, Sinks: sinks, Writer: writer, Host: target, Request: request})
}

// hostSessionTargets binds readiness reads to original creation evidence only.
func (p *approvedPrivateNetwork) hostSessionTargets(account string) (HostDiskTarget, IAMServiceAccountObservation, error) {
	identity, ok := p.identities["host-identity"]
	if !ok || len(p.instanceObservation.instance) == 0 {
		return HostDiskTarget{}, IAMServiceAccountObservation{}, errDeploymentHostSession
	}
	target := HostDiskTarget{Account: account, Project: p.instanceTarget.Project, Zone: p.instanceTarget.Zone, Instance: p.instanceObservation.identity}
	for _, kind := range []string{"boot-disk", "data-disk"} {
		original, ok := p.disks[kind]
		var saved struct{ Disk json.RawMessage }
		var disk provisionedDiskWire
		if !ok || json.Unmarshal(original.observation.disk.JSON(), &saved) != nil || json.Unmarshal(saved.Disk, &disk) != nil {
			return HostDiskTarget{}, IAMServiceAccountObservation{}, errDeploymentHostSession
		}
		created, err := time.Parse(time.RFC3339Nano, disk.Created)
		if err != nil {
			return HostDiskTarget{}, IAMServiceAccountObservation{}, errDeploymentHostSession
		}
		id := HostDiskIdentity{ComputeIdentity: ComputeIdentity{Name: disk.Name, ID: disk.ID, CreatedAt: created.UTC()}}
		if kind == "boot-disk" {
			id.Device = p.hostInstaller.inputs.Instance + "-boot"
			target.Boot = id
		} else {
			id.Device = p.hostInstaller.inputs.DataDevice
			target.Data = id
		}
	}
	return target, identity.IAMServiceAccountObservation, nil
}

func (s *deploymentHostSession) current(evidence control.OwnershipEvidence) (time.Time, bool) {
	until, refusal := s.currentCheck(evidence)
	return until, refusal == ""
}

// currentCheck names the first condition that ends the session's authority,
// or returns "" while every one holds.
func (s *deploymentHostSession) currentCheck(evidence control.OwnershipEvidence) (time.Time, string) {
	p := s.access.p
	now := p.owner.store.read.clock().UTC()
	until := s.until
	if approval := p.owner.storage.gate.approval.ValidUntil(); approval.Before(until) {
		until = approval
	}
	for i := range s.escrowChecks {
		if !s.escrowChecks[i].valid() {
			return until, "escrow-readback"
		}
	}
	if s.escrowWrite != nil && !s.escrowWrite.valid() {
		return until, "escrow-write"
	}
	switch {
	case s.failed:
		return until, "session-failed"
	case !now.Before(until):
		return until, "session-expiry"
	case !evidence.FreshAt(now):
		return until, "ownership-expiry"
	case !s.priorUnchanged():
		return until, "prior-records"
	}
	return until, ""
}

// RevalidateHostAdmission answers from the current provider snapshot and fresh
// ownership only. It records the admitted request so collection can begin.
func (s *deploymentHostSession) RevalidateHostAdmission(ctx context.Context, prepared []byte, evidence control.OwnershipEvidence) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.current(evidence)
	if ctx == nil || ctx.Err() != nil || !ok {
		return time.Time{}, errDeploymentHostSession
	}
	input, err := hostoperation.ParseRunnerInput(s.enrollment.runner, s.access.p.owner.store.read.clock().UTC())
	if err != nil {
		return time.Time{}, errDeploymentHostSession
	}
	now := s.access.p.owner.store.read.clock().UTC()
	if s.preparation == nil {
		review, err := input.ReviewPreparedInitialization(prepared, now)
		if err != nil {
			return time.Time{}, errDeploymentHostSession
		}
		s.preparation = &review
	}
	public, err := s.preparation.Revalidate(input, prepared, now)
	if err != nil || (s.request != nil && !sameHostRequest(*s.request, public.Request)) {
		return time.Time{}, errDeploymentHostSession
	}
	if s.request == nil {
		request := public.Request
		s.request = &request
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return until, nil
}

func sameHostRequest(a, b hostoperation.Request) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// IssueHostProtection signs nothing; it returns the permit document only when
// fresh collected evidence covers it, otherwise the caller waits.
func (s *deploymentHostSession) IssueHostProtection(ctx context.Context, kind string, request hostoperation.Request, claim, container string, evidence control.OwnershipEvidence, authorizedUntil time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	until, current := s.currentCheck(evidence)
	// Admission renewal runs concurrently and may extend the session after the
	// caller observed its window; the permit stays within what was observed
	// (race run 3735cb6a refused a storage permit at issue-permit-window).
	if authorizedUntil.Before(until) {
		until = authorizedUntil
	}
	switch {
	case ctx == nil || ctx.Err() != nil:
		return nil, hostIssueRefusal{"canceled"}
	case current != "":
		return nil, hostIssueRefusal{current}
	case !s.access.p.owner.store.read.clock().UTC().Before(until):
		return nil, hostIssueRefusal{"authorized-window"}
	case s.request == nil || !sameHostRequest(*s.request, request):
		return nil, hostIssueRefusal{"request"}
	}
	if len(s.issued[key]) != 0 {
		if kind == "escrow" && len(s.verified[key]) != 0 {
			return nil, hostoperation.ErrProtectionPending
		}
		return nil, hostIssueRefusal{"reissue"}
	}
	switch kind {
	case "escrow":
		if s.escrowStep >= len(hostoperation.EscrowSteps()) {
			return nil, hostIssueRefusal{"escrow-step"}
		}
		p := s.access.p
		now := p.owner.store.read.clock().UTC()
		if s.escrow == nil || !s.escrow.MatchesHostRequest(s.access.inputs.Account, request, p.escrow.desired, now) || !now.Before(s.escrow.ValidUntil().Add(-min(p.owner.store.read.evidenceTTL, hostBindingMaxLifetime)/4)) {
			return nil, hostoperation.ErrProtectionPending
		}
		valid := s.escrow.ValidUntil()
		for _, limit := range []time.Time{until, request.ExpiresAt, s.escrow.ObservedAt().Add(5 * time.Minute)} {
			if limit.Before(valid) {
				valid = limit
			}
		}
		protection := hostoperation.EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: claim, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: p.escrow.desired.SHA256(), ProtectionSHA256: s.escrow.SHA256(), ProjectNumber: p.owner.storage.gate.guard.ProjectNumber, ObservedAt: s.escrow.ObservedAt(), ValidUntil: valid}
		permit := hostoperation.EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: protection, Step: hostoperation.EscrowSteps()[s.escrowStep]}
		if s.escrowStep < 4 {
			permit.Parent = p.escrow.desired.Secrets()[s.escrowStep].Name
		}
		if s.escrowStep > 0 {
			prior := s.verified["escrow."+hostoperation.EscrowSteps()[s.escrowStep-1]]
			var receipt hostoperation.EscrowStepReceipt
			if json.Unmarshal(prior, &receipt) != nil || protection.ObservedAt.Before(receipt.CompletedAt) {
				return nil, hostIssueRefusal{"escrow-prior-receipt"}
			}
			permit.PreviousReceiptSHA256 = backupHash(prior)
		}
		document, err := json.Marshal(permit)
		if err != nil {
			return nil, hostIssueRefusal{"document"}
		}
		s.issued[key] = document
		return bytes.Clone(document), nil
	case "access":
		p := s.access.p
		now := p.owner.store.read.clock().UTC()
		if p.escrow == nil {
			return nil, hostIssueRefusal{"access-escrow"}
		}
		if s.granted == nil || now.Before(s.granted.observedAt) || !now.Before(s.granted.observedAt.Add(20*time.Second)) {
			return nil, hostoperation.ErrProtectionPending
		}
		valid := accessPermitValidUntil(s.granted.observedAt, until, request.ExpiresAt)
		if !permitCoversRun(valid, now, min(p.owner.store.read.evidenceTTL, control.EnvironmentLockLease), accessPermitMinimumRun) {
			return nil, hostoperation.ErrProtectionPending
		}
		document, err := json.Marshal(hostoperation.AccessProtectionPermit{Schema: "HostAccessProtectionV1", ClaimSHA256: claim, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: p.escrow.access.SHA256(), ProtectionSHA256: s.granted.digest, ProjectNumber: p.owner.storage.gate.guard.ProjectNumber, ObservedAt: s.granted.observedAt, ValidUntil: valid})
		if err != nil {
			return nil, hostIssueRefusal{"document"}
		}
		s.issued[key] = document
		return bytes.Clone(document), nil
	case "recover-catalog", "recover-data", "recover-accounts":
		p := s.access.p
		now := p.owner.store.read.clock().UTC()
		desired, err := hostPBMStorage(p)
		if err != nil || p.recovery == nil || len(s.verified["storage"]) == 0 {
			return nil, hostIssueRefusal{"recovery-state"}
		}
		storage := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
		permit, ok := p.recovery.permit(kind, storage, now, until, request.ExpiresAt)
		if !ok {
			return nil, hostIssueRefusal{"recovery-permit"}
		}
		if kind != "recover-data" && !permitCoversRun(permit.ValidUntil, now, min(p.owner.store.read.evidenceTTL, control.EnvironmentLockLease), recoveryPermitMinimumRun) {
			return nil, hostoperation.ErrProtectionPending
		}
		document, err := json.Marshal(permit)
		if err != nil {
			return nil, hostIssueRefusal{"document"}
		}
		s.issued[key] = document
		return bytes.Clone(document), nil
	case "storage", "backup":
		p := s.access.p
		now := p.owner.store.read.clock().UTC()
		desired, err := hostPBMStorage(p)
		if err != nil {
			return nil, hostIssueRefusal{"storage-configuration"}
		}
		storage := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
		if kind == "storage" {
			if s.escrowWrite == nil || s.storage == nil || !s.storage.MatchesHostRequest(s.access.inputs.Account, request, desired, now) || !now.Before(s.storage.ValidUntil().Add(-min(p.owner.store.read.evidenceTTL, hostBindingMaxLifetime)/4)) {
				return nil, hostoperation.ErrProtectionPending
			}
			valid := s.storage.ValidUntil()
			for _, limit := range []time.Time{until, request.ExpiresAt, s.storage.ObservedAt().Add(5 * time.Minute)} {
				if limit.Before(valid) {
					valid = limit
				}
			}
			steps := hostoperation.PBMStorageSteps()
			if s.storageStep < 0 || s.storageStep >= len(steps) {
				return nil, hostIssueRefusal{"storage-step"}
			}
			permit := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Step: steps[s.storageStep], Protection: hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: storage, ProtectionSHA256: s.storage.SHA256(), ObservedAt: s.storage.ObservedAt(), ValidUntil: valid}}
			if s.storageStep > 0 {
				prior := s.verified["storage."+steps[s.storageStep-1]]
				var receipt hostoperation.PBMStorageStepReceipt
				var previousPermit hostoperation.PBMStorageStepProtectionPermit
				if json.Unmarshal(s.issued["storage."+steps[s.storageStep-1]], &previousPermit) != nil || previousPermit.Protection.Request != storage || json.Unmarshal(prior, &receipt) != nil || permit.Protection.ObservedAt.Before(receipt.CompletedAt) {
					return nil, hostIssueRefusal{"storage-prior-receipt"}
				}
				permit.PreviousReceiptSHA256 = backupHash(prior)
			}
			document, err := json.Marshal(permit)
			if err != nil {
				return nil, hostIssueRefusal{"document"}
			}
			s.issued[key] = document
			return bytes.Clone(document), nil
		}
		if s.receipt == nil || s.storage == nil || s.budget == "" {
			return nil, hostIssueRefusal{"backup-prerequisites"}
		}
		if s.custody == nil || now.Before(s.custody.observedAt) || !now.Before(s.custody.observedAt.Add(20*time.Second)) {
			return nil, hostoperation.ErrProtectionPending
		}
		valid := s.custody.observedAt.Add(hostoperation.PBMBackupPermitLifetime)
		for _, limit := range []time.Time{until, request.ExpiresAt} {
			if limit.Before(valid) {
				valid = limit
			}
		}
		if !permitCoversRun(valid, now, min(p.owner.store.read.evidenceTTL, control.EnvironmentLockLease), backupPermitMinimumRun) {
			return nil, hostoperation.ErrProtectionPending
		}
		o := s.receipt.Observed
		protection, _ := json.Marshal(struct{ Storage, Custody string }{s.storage.SHA256(), s.custody.digest})
		document, err := json.Marshal(hostoperation.PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: storage, StorageConfigID: o.ConfigID, StorageDocumentSHA256: o.DocumentSHA256, StorageEpoch: o.Epoch, ProtectionSHA256: backupHash(protection), BudgetSHA256: s.budget, ObservedAt: s.custody.observedAt, ValidUntil: valid})
		if err != nil {
			return nil, hostIssueRefusal{"document"}
		}
		s.issued[key] = document
		return bytes.Clone(document), nil
	}
	return nil, hostIssueRefusal{"kind"}
}

// hostIssueRefusal names the fixed check that refused a protection permit, so
// the session's progress record can say which one; it keeps no provider text.
type hostIssueRefusal struct{ check string }

func (e hostIssueRefusal) Error() string        { return errDeploymentHostSession.Error() }
func (e hostIssueRefusal) Unwrap() error        { return errDeploymentHostSession }
func (e hostIssueRefusal) IssueRefusal() string { return e.check }

func (s *deploymentHostSession) RevalidateHostProtection(ctx context.Context, kind string, request hostoperation.Request, evidence control.OwnershipEvidence, document []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	_, ok := s.current(evidence)
	now := s.access.p.owner.store.read.clock().UTC()
	if ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued[key]) == 0 || !bytes.Equal(document, s.issued[key]) {
		return errDeploymentHostSession
	}
	if kind == "escrow" && (s.escrow == nil || !s.escrow.MatchesHostRequest(s.access.inputs.Account, request, s.access.p.escrow.desired, now)) {
		return errDeploymentHostSession
	}
	if kind == "storage" {
		desired, err := hostPBMStorage(s.access.p)
		if err != nil || s.storage == nil || !s.storage.MatchesHostRequest(s.access.inputs.Account, request, desired, now) {
			return errDeploymentHostSession
		}
	}
	if kind == "backup" && (s.custody == nil || !now.Before(s.custody.observedAt.Add(30*time.Second))) {
		return errDeploymentHostSession
	}
	if kind == "access" && (s.granted == nil || !now.Before(s.granted.observedAt.Add(30*time.Second))) {
		return errDeploymentHostSession
	}
	return nil
}

func hostPBMStorage(p *approvedPrivateNetwork) (host.PBMStorageConfiguration, error) {
	if p.escrow == nil {
		return host.PBMStorageConfiguration{}, errDeploymentHostSession
	}
	return host.RenderProvisionedPBMStorage(p.escrow.configuration)
}

// VerifyHostProtectionResult records the host receipt after control has
// validated its structure. The collector must independently read back the
// escrowed versions before storage protection can proceed.
func (s *deploymentHostSession) VerifyHostProtectionResult(ctx context.Context, kind string, request hostoperation.Request, evidence control.OwnershipEvidence, document, result []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	if _, ok := s.current(evidence); ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued[key]) == 0 || !bytes.Equal(document, s.issued[key]) || len(result) == 0 || len(s.verified[key]) != 0 {
		return errDeploymentHostSession
	}
	if kind == "storage" {
		if err := s.acceptStorageStep(document, result, s.access.p.owner.store.read.clock().UTC()); err != nil {
			return err
		}
	}
	if kind == "recover-accounts" {
		var receipt hostoperation.RecoveryAccountsReceipt
		if json.Unmarshal(result, &receipt) != nil || !receipt.Verified {
			return errDeploymentHostSession
		}
		// The backup permit binds the storage configuration stored now.
		s.receipt = &receipt.Storage
	}
	if kind == "access" {
		var receipt hostoperation.AccessReceipt
		if json.Unmarshal(result, &receipt) != nil || !receipt.Complete {
			return errDeploymentHostSession
		}
	}
	s.verified[key] = bytes.Clone(result)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

var _ control.DeploymentHostGate = (*deploymentHostSession)(nil)

// IssueHostActivation renders the boot grant. Resource identities come only
// from this operation's original creations; the host contributes only file
// digests, whose derivable entries the grant verifier recomputes.
func (s *deploymentHostSession) IssueHostActivation(ctx context.Context, request hostoperation.Request, claim string, ready hostoperation.ActivationReady, completion string, evidence control.OwnershipEvidence) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.current(evidence)
	p := s.access.p
	now := p.owner.store.read.clock().UTC()
	if ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued["activation"]) != 0 || len(s.verified["backup"]) == 0 || s.storage == nil || s.escrow == nil || s.escrowWrite == nil || s.readback == nil || len(s.issued["backup"]) == 0 || ready.ClaimSHA256 != claim || !backupUID.MatchString(completion) {
		return nil, errDeploymentHostSession
	}
	target, writer, err := p.hostSessionTargets(s.access.inputs.Account)
	if err != nil {
		return nil, err
	}
	in := s.access.inputs
	resources := hostoperation.BootResourceIdentity{Project: in.Project, ProjectNumber: p.owner.storage.gate.guard.ProjectNumber, Zone: in.Zone, InstanceName: target.Instance.Name, InstanceID: target.Instance.ID, ServiceAccount: writer.Email, BootDisk: hostoperation.BootDiskIdentity{Name: target.Boot.Name, ID: target.Boot.ID, DeviceName: target.Boot.Device}, DataDisk: hostoperation.BootDiskIdentity{Name: target.Data.Name, ID: target.Data.ID, DeviceName: target.Data.Device}}
	configuration := hostoperation.BootConfiguration{PrivateAddress: p.escrow.configuration.PrivateAddress(), ReplicaSet: request.ReplicaSet, MemberDNS: request.MemberDNS, Resources: resources, StackDirectory: in.StackDirectory, DataMount: in.DataMount, FilesystemUUID: request.FilesystemUUID, ManifestSHA256: request.ManifestSHA256, BundleSHA256: request.BundleSHA256, EngineSHA256: request.EngineSHA256, RuntimeSHA256: hostruntime.CatalogSHA256(), Files: append([]hostoperation.BootFileDigest(nil), ready.Files...)}
	configuration.BackupSchedule.Time, configuration.BackupSchedule.JitterMinutes = p.escrow.configuration.BackupSchedule()
	original := p.owner.store.original
	configuration.Control = hostlock.Target{Project: original.Identity.Project, ProjectNumber: resources.ProjectNumber, Environment: p.owner.storage.gate.approval.Scope().Environment, Bucket: original.Identity.Name, BucketGeneration: fmt.Sprint(original.Generation), BucketCreatedAt: original.TimeCreated}
	if !configuration.Control.Valid() || configuration.Control.Project != resources.Project || original.TimeCreated.After(now) {
		return nil, errDeploymentHostSession
	}
	protection, _ := json.Marshal(struct{ Escrow, EscrowVersions, Storage, Access, Backup string }{s.escrow.SHA256(), s.escrowWrite.digest, s.storage.SHA256(), s.readback.digest, backupHash(s.issued["backup"])})
	install := now.Add(30 * time.Second)
	if until.Before(install) {
		install = until
	}
	document, err := json.Marshal(hostoperation.BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: request.OperationID, ClaimSHA256: claim, Configuration: configuration, ProtectionSHA256: backupHash(protection), CompletionSHA256: completion, IssuedAt: now, InstallBefore: install})
	if err != nil || !install.After(now) {
		return nil, errDeploymentHostSession
	}
	s.issued["activation"] = document
	return bytes.Clone(document), nil
}

func (s *deploymentHostSession) RevalidateHostActivation(ctx context.Context, request hostoperation.Request, evidence control.OwnershipEvidence, document []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.current(evidence); ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || !bytes.Equal(document, s.issued["activation"]) {
		return errDeploymentHostSession
	}
	return nil
}

func (c *ReadClient) readCustodyDenyPolicy(ctx context.Context, common commandContext, id string) ([]byte, error) {
	return c.readBackupDenyPolicy(ctx, common, id)

}
