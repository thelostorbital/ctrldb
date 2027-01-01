// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errDeploymentHostEnrollment = errors.New("controller enrollment incomplete; preserve original records and investigate; do not retry")

type deploymentHostEnrollment struct {
	access  *deploymentHostInstaller
	volume  []byte
	runtime []byte
	// prior reports that the predecessor stage records are unchanged; plan,
	// filesystemUUID, runtimeDirectory and mode come from those verified
	// stages and the owning operation's reviewed plan.
	prior            func() bool
	plan             []byte
	filesystemUUID   string
	runtimeDirectory string
	mode             string
	// Protected storage chains every escrow record through its predecessors.
	protected       control.DeploymentBackupStorageEvidence
	protectedJSON   []byte
	metrics         control.DeploymentHostMetricsEvidence
	metricsJSON     []byte
	expires         time.Time
	controllerKey   func() crypto.Signer
	public          []byte
	runner, payload []byte
	request         hosttransport.EnrollmentRequest
	guest           hosttransport.GuestIdentity
	dispatch        *hosttransport.EnrollmentReview
	outcome         hosttransport.EnrollmentOutcome
	verification    hosttransport.EnrollmentVerification
}

func (s *deploymentHostEnrollment) priorUnchanged() bool {
	if s == nil || s.access == nil || s.access.p == nil {
		return false
	}
	v := s.access.p.hostVolume
	r := s.access.p.hostRuntime
	if current := s.protected.JSON(); len(current) == 0 || !bytes.Equal(current, s.protectedJSON) {
		return false
	}
	if current := s.metrics.JSON(); len(current) == 0 || !bytes.Equal(current, s.metricsJSON) {
		return false
	}
	if r == nil || !r.priorUnchanged() || r.access.journal == nil || !r.access.journal.unchanged() || len(s.runtime) == 0 || !bytes.Equal(r.access.journal.records["verified"].data, s.runtime) {
		return false
	}
	return v != nil && v.priorUnchanged() && v.access.journal != nil && v.access.journal.unchanged() && len(s.volume) != 0 && bytes.Equal(v.access.journal.records["verified"].data, s.volume)
}

// enrollHost binds the explicitly selected controller key to the original installed host and
// verified volume. No saved receipt can reconstruct this in-memory authority.
// Enrollment alone does not authorize database initialization.
func (r *approvedDeploymentPrerequisites) enrollHost(ctx context.Context, key crypto.Signer, expectedPin string) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return nil, errDeploymentHostEnrollment
	}
	public, keyErr := controllerkey.PublicKey(key)
	if keyErr != nil || backupHash(public) != expectedPin {
		return nil, errDeploymentHostEnrollment
	}
	p := r.provider
	p.mu.Lock()
	if p.failed || p.hostEnrollment != nil || p.phase != "host-metrics-verified" || p.hostVolume == nil || p.hostRuntime == nil || p.escrow == nil || p.backup == nil || p.hostMetrics == nil || len(r.HostReadBinding.JSON()) == 0 || len(r.BackupStorage.JSON()) == 0 || len(r.HostMetrics.JSON()) == 0 {
		p.mu.Unlock()
		return nil, errDeploymentHostEnrollment
	}
	s := &deploymentHostEnrollment{access: &deploymentHostInstaller{p: p, env: p, host: p.hostInstaller.host}, volume: bytes.Clone(r.HostVolume), runtime: bytes.Clone(r.HostRuntime), protected: r.BackupStorage, protectedJSON: r.BackupStorage.JSON(), metrics: r.HostMetrics, metricsJSON: r.HostMetrics.JSON(),
		plan: p.plan.JSON(), filesystemUUID: p.hostVolume.request.FilesystemUUID, runtimeDirectory: p.hostRuntime.verification.SourceDirectory}
	if p.recovery != nil {
		s.mode = hostoperation.RecoveryMode
	}
	s.prior = s.priorUnchanged
	p.hostEnrollment = s
	p.mu.Unlock()
	defer func() {
		if err != nil {
			s.controllerKey = nil
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	if !s.priorUnchanged() {
		return nil, errDeploymentHostEnrollment
	}
	c, a := p.owner.store.read, s.access
	a.inputs, err = p.plan.HostBootstrap(c.clock().UTC())
	if err != nil || a.inputs != p.hostInstaller.inputs {
		return nil, errDeploymentHostEnrollment
	}
	approval := p.owner.storage.gate.approval
	a.deadline = c.clock().UTC().Add(hostStageLifetime)
	if approval.ValidUntil().Before(a.deadline) {
		a.deadline = approval.ValidUntil()
	}
	s.expires = c.clock().UTC().Add(hostsession.MaxDuration).Truncate(time.Second)
	if approval.ValidUntil().Before(s.expires) {
		s.expires = approval.ValidUntil().Truncate(time.Second)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	a.requestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	a.pin = p.hostInstaller.pin
	s.public = bytes.Clone(public)
	s.controllerKey = func() crypto.Signer { return key }
	owner, workErr := control.DuringDeploymentHostInstallation(ctx, p.owner.binding, approval, r.HostReadBinding, a.deadline, s.enroll)
	response, _ = json.Marshal(s.outcome)
	if workErr != nil {
		return response, workErr
	}
	if !s.priorUnchanged() || a.journal == nil || !a.journal.unchanged() || s.outcome.Receipt == nil || s.verification.Schema != "HostEnrollmentVerificationV1" || !owner.FreshAt(c.clock().UTC()) || ctx.Err() != nil {
		return response, errDeploymentHostEnrollment
	}
	completed := struct {
		Schema       string
		Guest        hosttransport.GuestIdentity
		Verification hosttransport.EnrollmentVerification
		Ownership    json.RawMessage
	}{"DeploymentHostEnrollmentVerifiedV1", s.guest, s.verification, owner.JSON()}
	if err := a.journal.write("verified", completed); err != nil {
		return response, err
	}
	r.HostEnrollment, _ = json.Marshal(completed)
	p.mu.Lock()
	p.phase = "host-enrolled"
	p.mu.Unlock()
	return bytes.Clone(r.HostEnrollment), nil
}

func (s *deploymentHostEnrollment) enroll(ctx context.Context) error {
	a := s.access
	directory := a.env.stageDirectory()
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return errDeploymentHostEnrollment
	}
	a.journal = &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-enrollment-" + a.env.stageOperation().OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "guest-failures", "guest", "inputs", "dispatch", "receipt", "outcome", "readback-sign-intent", "readback-sign-result", "readback", "verified"} {
		if _, err := os.Lstat(a.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return errDeploymentHostEnrollment
		}
	}
	if err := a.journal.write("intent", struct {
		Schema, VolumeSHA256, RuntimeSHA256, ControllerKeySHA256 string
		Deadline, SessionExpiresAt                               time.Time
	}{"DeploymentHostEnrollmentIntentV1", backupHash(s.volume), backupHash(s.runtime), backupHash(s.public), a.deadline, s.expires}); err != nil {
		return err
	}
	if err := a.revalidate(ctx); err != nil {
		return err
	}
	if err := a.authorize(ctx); err != nil {
		return err
	}
	var plan struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(s.plan, &plan) != nil {
		return errDeploymentHostEnrollment
	}
	doc, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return err
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		return err
	}
	// The guest identity read is read-only. One failed attempt is retried
	// once over a new tunnel, and any failure is recorded first: live attempt
	// 149 lost its restore target when this read failed six seconds after the
	// tunnel started, with nothing recording why.
	var stream net.Conn
	var guestAttempts []string
	err = errDeploymentHostEnrollment
	for try := 0; try < 2 && ctx.Err() == nil; try++ {
		stream, err = a.connect(ctx)
		if err != nil {
			guestAttempts = append(guestAttempts, "connect failed")
			continue
		}
		s.guest, err = hosttransport.ObserveGuestIdentity(ctx, stream, a.request, a.inputs.Instance, cfg.PrivateAddress())
		if err == nil {
			break
		}
		s.guest = hosttransport.GuestIdentity{}
		guestAttempts = append(guestAttempts, "guest read failed; tunnel "+enrollmentTunnelSummary(stream))
	}
	if len(guestAttempts) > 0 {
		if writeErr := a.journal.write("guest-failures", struct {
			Failures  []string
			Succeeded bool
		}{guestAttempts, err == nil}); writeErr != nil {
			return writeErr
		}
	}
	if err != nil {
		return err
	}
	if err := a.journal.write("guest", s.guest); err != nil {
		return err
	}
	if err := s.makeInput(doc.JSON(), cfg.Revision()); err != nil {
		return err
	}
	if err := a.journal.write("inputs", json.RawMessage(s.payload)); err != nil {
		return err
	}
	// Connected only after the pre-dispatch record (see InstallBootstrap).
	s.outcome, err = hosttransport.EnrollControllerSession(ctx, a.connect, s.request, s.payload, s)
	if writeErr := a.journal.write("outcome", s.outcome); writeErr != nil {
		return writeErr
	}
	if err != nil || s.outcome.Receipt == nil {
		return errDeploymentHostEnrollment
	}
	// The enrollment certificate was signed before the guest read, dispatch
	// and their revalidations. At live latency the readback began seconds
	// before it expired (live attempt 146: signed 15:32:11, readback 15:36:50;
	// both readback attempts were refused). Take a separate read-only
	// certificate, as installation and runtime readbacks do, keeping the
	// enrolled session's expiry and key binding.
	if err = a.revalidate(ctx); err != nil {
		return err
	}
	if err = a.authorizeFor(ctx, "readback-"); err != nil {
		return err
	}
	read := s.request
	read.SSH = a.request.SSH
	read.SSH.ExpiresAt, read.SSH.SessionKeySHA256 = s.request.SSH.ExpiresAt, s.request.SSH.SessionKeySHA256
	// The readback runs the host's read-only verify-enrollment. One failed
	// attempt is retried once over a new tunnel: live attempt 145 lost its
	// restore target after a single readback failed three seconds after
	// connecting, with nothing recording why. A retry cannot change the host,
	// and only a complete, exactly matching verification is accepted.
	var attempts []string
	err = errDeploymentHostEnrollment
	for try := 0; try < 2 && ctx.Err() == nil; try++ {
		stream, err = a.connect(ctx)
		if err != nil {
			attempts = append(attempts, "connect failed")
			continue
		}
		s.verification, err = hosttransport.VerifyControllerEnrollment(ctx, stream, read, s.payload, *s.outcome.Receipt)
		if err == nil {
			break
		}
		s.verification = hosttransport.EnrollmentVerification{}
		attempts = append(attempts, "verification failed; tunnel "+enrollmentTunnelSummary(stream))
	}
	if writeErr := a.journal.write("readback", struct {
		Verification hosttransport.EnrollmentVerification
		Succeeded    bool
		Failures     []string `json:",omitempty"`
	}{s.verification, err == nil, attempts}); writeErr != nil {
		return writeErr
	}
	if err != nil {
		return err
	}
	return a.revalidate(ctx)
}

// enrollmentTunnelSummary says how a closed IAP tunnel ended ("exited" when
// it dropped on its own, "stopped" when CtrlDB closed it); other transports
// have no summary.
func enrollmentTunnelSummary(stream net.Conn) string {
	if t, ok := stream.(*iapStream); ok {
		if summary := t.exitSummary(); summary != "" {
			return summary
		}
	}
	return "unknown"
}

func (s *deploymentHostEnrollment) makeInput(manifest []byte, revision string) error {
	a := s.access
	scope := a.env.stageOperation()
	layout, err := hostlayout.New(a.inputs.StackDirectory, a.inputs.DataMount)
	if err != nil {
		return err
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		return err
	}
	var projection struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	if json.Unmarshal(manifest, &projection) != nil {
		return errDeploymentHostEnrollment
	}
	pin := backupHash(s.public)
	request := hostoperation.Request{OperationID: scope.OperationID, Project: a.inputs.Project, Zone: a.inputs.Zone, InstanceID: a.pin.InstanceID, FilesystemUUID: s.filesystemUUID, BootDevice: a.inputs.Instance + "-boot", DataDevice: a.inputs.DataDevice, ManifestSHA256: revision, PlanSHA256: scope.PlanSHA256, BundleSHA256: a.inputs.Executor.BundleSHA256, EngineSHA256: engine.SHA256(), ReplicaSet: projection.Spec.MongoDB.ReplicaSet, MemberDNS: s.guest.Hostname, Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: s.expires, EscrowControllerKeySHA256: pin, PBMControllerKeySHA256: pin}
	runtimeDirectory, err := hostruntime.SourceDirectory(a.inputs.StackDirectory)
	if err != nil || s.runtimeDirectory == "" || runtimeDirectory != s.runtimeDirectory {
		return errDeploymentHostEnrollment
	}
	s.runner, err = json.Marshal(hostoperation.RunnerInput{Schema: "HostRunnerInputV1", Request: request, Manifest: manifest, RuntimeDirectory: runtimeDirectory, Mode: s.mode})
	if err != nil {
		return err
	}
	s.payload, err = json.Marshal(hostoperation.SessionEnrollmentInput{Schema: "HostSessionEnrollmentV1", PublicKey: s.public, RunnerInput: s.runner})
	if err != nil {
		return err
	}
	// The enrolled runner deadline is separate from the short-lived login
	// certificate. Every connection still authenticates with a current certificate;
	// this preparation callback remains bounded by its original five-minute stage.
	access := a.request.SSH
	access.ExpiresAt, access.SessionKeySHA256 = s.expires, pin
	s.request = hosttransport.EnrollmentRequest{SSH: access, OperationID: request.OperationID, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID}
	return hosttransport.VerifyEnrollmentPayload(context.Background(), s.request, s.payload)
}

func (s *deploymentHostEnrollment) BeforeEnrollment(ctx context.Context, review hosttransport.EnrollmentReview) error {
	a := s.access
	if s.dispatch != nil || s.prior == nil || !s.prior() || review.OperationID != s.request.OperationID || review.Project != s.request.Project || review.Zone != s.request.Zone || review.InstanceID != s.request.InstanceID || review.SessionKeySHA256 != backupHash(s.public) || review.InputSHA256 != backupHash(s.runner) || review.PayloadSHA256 != backupHash(s.payload) || review.ExpiresAt != s.expires {
		return errDeploymentHostEnrollment
	}
	if err := a.revalidate(ctx); err != nil {
		return err
	}
	if err := a.journal.write("dispatch", review); err != nil {
		return err
	}
	s.dispatch = &review
	if !a.env.stageCurrent(ctx) {
		return errDeploymentHostEnrollment
	}
	return nil
}
func (s *deploymentHostEnrollment) RecordEnrollmentResult(_ context.Context, review hosttransport.EnrollmentReview, receipt hostoperation.SessionEnrollmentReceipt) error {
	if s.dispatch == nil || *s.dispatch != review {
		return errDeploymentHostEnrollment
	}
	return s.access.journal.write("receipt", receipt)
}
