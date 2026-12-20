// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

type vmMaintenanceCredentialJournal struct {
	*deploymentWriteJournalFiles
	mu             sync.Mutex
	phase          *maintenanceRecoveryPhase
	history        *originalVMMaintenanceHistory
	approval       control.DeploymentApproval
	started, until time.Time
	consumed       bool
}

// The credential is process-local. Saved hashes cannot reconstruct a signer.
type vmMaintenanceCredential struct {
	access  hosttransport.Request
	journal *vmMaintenanceCredentialJournal
}

func (v vmMaintenanceCredential) matches(h *originalVMMaintenanceHistory, a control.DeploymentApproval, now time.Time) bool {
	j := v.journal
	if j == nil {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.history != h || j.approval.Scope() != a.Scope() || !j.consumed || !j.custodyCurrent() || !j.unchanged() || len(j.records["ready"].data) == 0 || !originalMaintenanceLoginMatches(h, a, now) || now.Before(j.started) || !now.Before(v.access.ExpiresAt) || v.access.ExpiresAt.After(j.until) {
		return false
	}
	return originalMaintenanceAccessMatches(h.basis, v.access, now, 5*time.Minute)
}

func prepareVMMaintenanceCredentialJournal(directory control.StateDirectory, h *originalVMMaintenanceHistory, a control.DeploymentApproval, at, until time.Time) (*vmMaintenanceCredentialJournal, error) {
	return prepareVMMaintenanceCredentialJournalForPhase(directory, h, a, at, until, nil)
}

// A non-nil phase is supplied only while its parent mutex is held.
func prepareVMMaintenanceCredentialJournalForPhase(directory control.StateDirectory, h *originalVMMaintenanceHistory, a control.DeploymentApproval, at, until time.Time, phase *maintenanceRecoveryPhase) (*vmMaintenanceCredentialJournal, error) {
	if !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.Sub(at) > 5*time.Minute || until.After(a.ValidUntil()) || !originalMaintenanceLoginMatches(h, a, at) {
		return nil, errOSLoginCertificate
	}
	if directory.Path() != h.basis.source.directory.Path() {
		return nil, errOSLoginCertificate
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errOSLoginCertificate
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return nil, errOSLoginCertificate
	}
	prefix := "deployment-vm-maintenance-" + a.Scope().OperationID + "-credential"
	if phase != nil {
		if !phase.currentLocked() || phase.parent.history != h || phase.parent.approval.Scope() != a.Scope() || until.After(phase.until) {
			return nil, errOSLoginCertificate
		}
		prefix = "deployment-vm-maintenance-" + a.Scope().OperationID + "-recovery-credential"
	}
	j := &vmMaintenanceCredentialJournal{phase: phase, deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: prefix, records: map[string]deploymentLockJournalFile{}}, history: h, approval: a, started: at, until: until}
	if !j.slotsAbsent("intent", "admission", "dispatch", "result", "ready") {
		return nil, errOSLoginCertificate
	}
	if phase == nil {
		err = j.write("intent", struct {
			Schema, SourceSHA256   string
			Approval               json.RawMessage
			IntendedAt, ValidUntil time.Time
		}{"VMMaintenanceCredentialIntentV1", h.basis.sourceSHA, a.JSON(), at, until})
	} else {
		err = j.write("intent", struct {
			Schema, SourceSHA256, RecoveryPhaseSHA256 string
			Approval                                  json.RawMessage
			IntendedAt, ValidUntil                    time.Time
		}{"VMMaintenanceRecoveryCredentialIntentV1", h.basis.sourceSHA, phase.digest, a.JSON(), at, until})
	}
	if err != nil {
		return nil, errOSLoginCertificate
	}
	return j, nil
}

func (j *vmMaintenanceCredentialJournal) slotsAbsent(kinds ...string) bool {
	for _, kind := range kinds {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

type maintenanceCredentialCalls struct {
	compute  func(context.Context) (originalVMMaintenanceCompute, error)
	recovery func(context.Context) (originalVMMaintenanceRecovery, error)
	login    func(context.Context) (originalVMMaintenanceLoginAdmission, error)
	profile  func(context.Context) (OSLoginIdentity, error)
	pin      func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error)
	sign     func(context.Context, osloginCertificateTarget) ([]byte, error)
}

// Reserve before reads, dispatch once under continuous ownership, and persist
// the result before parsing it. An ambiguous outcome permanently consumes this
// journal. Certificate and private-key bytes never enter the durable records.
func (j *vmMaintenanceCredentialJournal) issue(ctx context.Context, owner *control.DeploymentOwnership, clock func() time.Time, call maintenanceCredentialCalls) (vmMaintenanceCredential, error) {
	fail := func() (vmMaintenanceCredential, error) {
		if j != nil && j.phase != nil {
			j.phase.refuseCredential()
		}
		return vmMaintenanceCredential{}, errOSLoginCertificate
	}
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail()
	}
	j.consumed = true
	if ctx == nil || ctx.Err() != nil || owner == nil || clock == nil || call.compute == nil || call.recovery == nil || call.login == nil || call.profile == nil || call.pin == nil || call.sign == nil || !j.unchanged() || !j.slotsAbsent("admission", "dispatch", "result", "ready") {
		return fail()
	}
	if !j.custodyCurrent() || j.phase != nil && owner != j.phase.owner {
		return fail()
	}
	if j.phase != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(j.phase.parent.ctx, cancel)
		defer func() { stop(); cancel() }()
	}
	h, a := j.history, j.approval
	started := clock().UTC()
	if started.Before(j.started) || !started.Before(j.until) || !originalMaintenanceLoginMatches(h, a, started) {
		return fail()
	}
	var access hosttransport.Request
	var completed time.Time
	// refused names, in fixed text, the check that refused inside the stage.
	var refused string
	refuse := func(stage string) error {
		refused = stage
		return errOSLoginCertificate
	}
	_, stageErr := control.DuringVMMaintenanceStage(ctx, owner, a, j.until, func(stageCtx context.Context) error {
		until, last := j.until, started
		current := func() bool {
			now := clock().UTC()
			ok := stageCtx.Err() == nil && !now.Before(last) && now.Before(until) && originalMaintenanceLoginMatches(h, a, now) && j.custodyCurrent() && j.unchanged()
			last = now
			return ok
		}
		if !current() {
			return refuse("stage clock")
		}
		recovery, err := call.recovery(stageCtx)
		if err != nil || !current() || recovery.observedAt.Before(started) || !recovery.current(h, last) {
			return refuse("recovery")
		}
		if recovery.validUntil.Before(until) {
			until = recovery.validUntil
		}
		login, err := call.login(stageCtx)
		if err != nil || !current() || login.observedAt.Before(started) || !login.matches(h, a, last) {
			return refuse("login admission")
		}
		if login.validUntil.Before(until) {
			until = login.validUntil
		}
		profile, err := call.profile(stageCtx)
		s := h.basis.source
		if err != nil || !current() || profile.observedAt.Before(started) || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) {
			return refuse("OS Login profile")
		}
		if profile.validUntil.Before(until) {
			until = profile.validUntil
		}
		target := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
		pin, err := call.pin(stageCtx, target)
		if err != nil || !current() || pin.observedAt.Before(started) || !pin.FreshFor(target, last) {
			return refuse("host key")
		}
		if pin.validUntil.Before(until) {
			until = pin.validUntil
		}
		// Ownership is observed before the compute read: at live provider speed
		// the observation takes about 45 s, which expired the one-minute compute
		// evidence before signing when it ran after the admission record.
		if _, err := owner.Observe(stageCtx); err != nil || !current() {
			return refuse("ownership before signing")
		}
		// The one-minute compute evidence is read last, just before signing: the
		// recovery read takes minutes at live provider speed, so reading compute
		// first let it expire before the certificate was requested.
		compute, err := call.compute(stageCtx)
		if err != nil || !current() || compute.observedAt.Before(started) || !compute.current(h, last) {
			return refuse("compute")
		}
		if compute.validUntil.Before(until) {
			until = compute.validUntil
		}
		key, err := pin.PublicKey()
		if err != nil {
			return refuse("host key")
		}
		ephemeral, err := hosttransport.NewLoginKey()
		if err != nil {
			return refuse("login key")
		}
		signTarget := osloginCertificateTarget{Account: s.inputs.Account, Project: s.inputs.Project, Region: s.inputs.Region, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, ServiceAccount: s.inputs.ServiceAccount, PublicKey: string(ephemeral.PublicKey())}
		fresh := func() bool {
			return current() && compute.current(h, last) && recovery.current(h, last) && login.matches(h, a, last) && profile.FreshFor(target.Account, target.Project, last) && pin.FreshFor(target, last)
		}
		if !signTarget.valid() || !fresh() {
			return refuse("evidence before signing")
		}
		if j.write("admission", struct {
			Schema, PublicKeySHA256, ProfileSHA256, HostKeySHA256         string
			Login                                                         json.RawMessage
			InstanceSHA256, RecoveryRouteSHA256, RecoveryProtectionSHA256 string
			Target                                                        BootstrapHostKeyTarget
			ObservedAt, ValidUntil                                        time.Time
		}{"VMMaintenanceCredentialAdmissionV1", backupHash(ephemeral.PublicKey()), profile.SHA256(), backupHash(key.Marshal()), login.JSON(), compute.instanceSHA, recovery.routeSHA, recovery.protectionSHA, target, last, until}) != nil {
			return refuse("admission record")
		}
		// Newest makes no provider request; it refuses once the ownership
		// continuity window observed above has lapsed.
		if _, held := owner.Newest(); !held || !fresh() || !j.slotsAbsent("dispatch", "result", "ready") {
			return refuse("ownership before signing")
		}
		if j.write("dispatch", struct {
			Schema, IntentSHA256, AdmissionSHA256 string
			At                                    time.Time
		}{"VMMaintenanceCredentialDispatchV1", backupHash(j.records["intent"].data), backupHash(j.records["admission"].data), last}) != nil || !fresh() {
			return refuse("dispatch record")
		}
		dispatched := last
		signCtx, cancel := context.WithTimeout(stageCtx, until.Sub(dispatched))
		certificate, signErr := call.sign(signCtx, signTarget)
		ended := signCtx.Err() != nil
		cancel()
		received := clock().UTC()
		if j.write("result", struct {
			Schema, CertificateSHA256        string
			TransportSucceeded, ContextEnded bool
			DispatchedAt, ReceivedAt         time.Time
		}{"VMMaintenanceCredentialResultV1", backupHash(certificate), signErr == nil, ended || stageCtx.Err() != nil, dispatched, received}) != nil {
			return refuse("result record")
		}
		if signErr != nil || ended || received.Before(dispatched) || !received.Before(until) {
			return refuse("certificate signing")
		}
		last = received
		if !fresh() {
			return refuse("evidence after signing")
		}
		signer, err := ephemeral.CertificateSigner(certificate, profile.Username(), last)
		if err != nil {
			return refuse("certificate")
		}
		cert, ok := signer.PublicKey().(*ssh.Certificate)
		if !ok || cert.ValidBefore > uint64(1<<63-1) {
			return refuse("certificate")
		}
		expires := j.until
		if end := time.Unix(int64(cert.ValidBefore), 0).UTC(); end.Before(expires) {
			expires = end
		}
		expires = expires.Truncate(time.Second)
		if !last.Before(expires) || !fresh() {
			return refuse("certificate lifetime")
		}
		completed = last
		cfg := h.basis.boot.grant.Configuration()
		controlRead := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: s.host.Instance.ID, Instance: s.host.Instance.Name, Zone: s.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
		access = hosttransport.Request{ControlRead: &controlRead, SessionKeySHA256: h.basis.boot.grant.SessionKeySHA256(), User: profile.Username(), Stack: s.inputs.StackDirectory, ReleaseSHA256: s.inputs.Executor.BundleSHA256, HostKey: key, Signer: signer, ExpiresAt: expires}
		return nil
	})
	if stageErr != nil || access.Signer == nil {
		if refused != "" {
			// A named refusal still revokes the recovery phase, as fail does.
			if j.phase != nil {
				j.phase.refuseCredential()
			}
			return vmMaintenanceCredential{}, credentialRefusal(refused)
		}
		return fail()
	}
	now := clock().UTC()
	if ctx.Err() != nil || now.Before(completed) || !now.Before(access.ExpiresAt) || !originalMaintenanceLoginMatches(h, a, now) || !j.custodyCurrent() || !j.unchanged() {
		return fail()
	}
	if j.write("ready", struct {
		Schema, ResultSHA256    string
		CompletedAt, ValidUntil time.Time
	}{"VMMaintenanceCredentialReadyV1", backupHash(j.records["result"].data), now, access.ExpiresAt}) != nil {
		return fail()
	}
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || !finished.Before(access.ExpiresAt) || !originalMaintenanceLoginMatches(h, a, finished) || !j.custodyCurrent() || !j.unchanged() {
		return fail()
	}
	return vmMaintenanceCredential{access: access, journal: j}, nil
}

func (c *ReadClient) issueVMMaintenanceCredential(ctx context.Context, j *vmMaintenanceCredentialJournal, owner *control.DeploymentOwnership) (vmMaintenanceCredential, error) {
	if c == nil || c.boundary == nil || c.clock == nil || j == nil || ctx == nil || ctx.Err() != nil || owner == nil || !originalMaintenanceLoginMatches(j.history, j.approval, c.clock().UTC()) {
		return vmMaintenanceCredential{}, errOSLoginCertificate
	}
	s := j.history.basis.source
	return j.issue(ctx, owner, c.clock, maintenanceCredentialCalls{
		compute: func(ctx context.Context) (originalVMMaintenanceCompute, error) {
			return c.readOriginalVMMaintenanceCompute(ctx, j.history)
		},
		recovery: func(ctx context.Context) (originalVMMaintenanceRecovery, error) {
			return c.readOriginalVMMaintenanceRecovery(ctx, j.history)
		},
		login: func(ctx context.Context) (originalVMMaintenanceLoginAdmission, error) {
			return c.readOriginalVMMaintenanceLogin(ctx, j.history, j.approval)
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: c.ObserveBootstrapHostKey,
		sign: func(ctx context.Context, target osloginCertificateTarget) ([]byte, error) {
			return c.signOSLoginCertificate(ctx, target)
		},
	})
}
