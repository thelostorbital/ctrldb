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

type hostInspectionCredentialJournal struct {
	*deploymentWriteJournalFiles
	mu             sync.Mutex
	history        *hostInspectionHistory
	approval       control.DeploymentApproval
	started, until time.Time
	consumed       bool
}

// The credential is process-local. Saved hashes cannot reconstruct a signer.
type hostInspectionCredential struct {
	access  hosttransport.Request
	journal *hostInspectionCredentialJournal
}

func (v hostInspectionCredential) matches(h *hostInspectionHistory, a control.DeploymentApproval, now time.Time) bool {
	j := v.journal
	if j == nil {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.history != h || j.approval.Scope() != a.Scope() || !j.consumed || !j.unchanged() || len(j.records["ready"].data) == 0 || !hostInspectionApprovalMatches(h, a, now) || now.Before(j.started) || !now.Before(v.access.ExpiresAt) || v.access.ExpiresAt.After(j.until) {
		return false
	}
	return hostInspectionAccessMatches(h, v.access, now)
}

func prepareHostInspectionCredentialJournal(directory control.StateDirectory, h *hostInspectionHistory, a control.DeploymentApproval, at, until time.Time) (*hostInspectionCredentialJournal, error) {
	if !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.Sub(at) > 5*time.Minute || until.After(a.ValidUntil()) || !hostInspectionApprovalMatches(h, a, at) {
		return nil, errOSLoginCertificate
	}
	if directory.Path() != h.source.directory.Path() {
		return nil, errOSLoginCertificate
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errOSLoginCertificate
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return nil, errOSLoginCertificate
	}
	j := &hostInspectionCredentialJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-inspection-" + a.Scope().OperationID + "-credential", records: map[string]deploymentLockJournalFile{}}, history: h, approval: a, started: at, until: until}
	if !j.slotsAbsent("intent", "admission", "dispatch", "result", "ready") {
		return nil, errOSLoginCertificate
	}
	err = j.write("intent", struct {
		Schema, SourceSHA256   string
		Approval               json.RawMessage
		IntendedAt, ValidUntil time.Time
	}{"HostInspectionCredentialIntentV1", h.review.SourceSHA256, a.JSON(), at, until})
	if err != nil {
		return nil, errOSLoginCertificate
	}
	return j, nil
}

func (j *hostInspectionCredentialJournal) slotsAbsent(kinds ...string) bool {
	for _, kind := range kinds {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

type inspectionCredentialCalls struct {
	login   func(context.Context) (hostInspectionLoginAdmission, error)
	profile func(context.Context) (OSLoginIdentity, error)
	pin     func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error)
	sign    func(context.Context, osloginCertificateTarget) ([]byte, error)
}

// Reserve before reads, dispatch once under continuous ownership, and persist
// the result before parsing it. An ambiguous outcome permanently consumes this
// journal. Certificate and private-key bytes never enter the durable records.
func (j *hostInspectionCredentialJournal) issue(ctx context.Context, owner *control.DeploymentOwnership, clock func() time.Time, call inspectionCredentialCalls) (hostInspectionCredential, error) {
	fail := func() (hostInspectionCredential, error) { return hostInspectionCredential{}, errOSLoginCertificate }
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail()
	}
	j.consumed = true
	if ctx == nil || ctx.Err() != nil || owner == nil || clock == nil || call.login == nil || call.profile == nil || call.pin == nil || call.sign == nil || !j.unchanged() || !j.slotsAbsent("admission", "dispatch", "result", "ready") {
		return fail()
	}
	h, a := j.history, j.approval
	started := clock().UTC()
	if started.Before(j.started) || !started.Before(j.until) || !hostInspectionApprovalMatches(h, a, started) {
		return fail()
	}
	var access hosttransport.Request
	var completed time.Time
	_, stageErr := control.DuringHostInspectionStage(ctx, owner, a, j.until, func(stageCtx context.Context) error {
		until, last := j.until, started
		current := func() bool {
			now := clock().UTC()
			ok := stageCtx.Err() == nil && !now.Before(last) && now.Before(until) && hostInspectionApprovalMatches(h, a, now) && j.unchanged()
			last = now
			return ok
		}
		login, err := call.login(stageCtx)
		if err != nil || !current() || login.observedAt.Before(started) || !login.matches(h, a, last) {
			return errOSLoginCertificate
		}
		if login.validUntil.Before(until) {
			until = login.validUntil
		}
		profile, err := call.profile(stageCtx)
		s := h.source
		if err != nil || !current() || profile.observedAt.Before(started) || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) {
			return errOSLoginCertificate
		}
		if profile.validUntil.Before(until) {
			until = profile.validUntil
		}
		target := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
		pin, err := call.pin(stageCtx, target)
		if err != nil || !current() || pin.observedAt.Before(started) || !pin.FreshFor(target, last) {
			return errOSLoginCertificate
		}
		if pin.validUntil.Before(until) {
			until = pin.validUntil
		}
		key, err := pin.PublicKey()
		if err != nil {
			return errOSLoginCertificate
		}
		ephemeral, err := hosttransport.NewLoginKey()
		if err != nil {
			return errOSLoginCertificate
		}
		signTarget := osloginCertificateTarget{Account: s.inputs.Account, Project: s.inputs.Project, Region: s.inputs.Region, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, ServiceAccount: s.inputs.ServiceAccount, PublicKey: string(ephemeral.PublicKey())}
		fresh := func() bool {
			return current() && login.matches(h, a, last) && profile.FreshFor(target.Account, target.Project, last) && pin.FreshFor(target, last)
		}
		if !signTarget.valid() || !fresh() {
			return errOSLoginCertificate
		}
		if j.write("admission", struct {
			Schema, PublicKeySHA256, ProfileSHA256, HostKeySHA256 string
			Login                                                 json.RawMessage
			Target                                                BootstrapHostKeyTarget
			ObservedAt, ValidUntil                                time.Time
		}{"HostInspectionCredentialAdmissionV1", backupHash(ephemeral.PublicKey()), profile.SHA256(), backupHash(key.Marshal()), login.JSON(), target, last, until}) != nil {
			return errOSLoginCertificate
		}
		if _, err := owner.Observe(stageCtx); err != nil || !fresh() || !j.slotsAbsent("dispatch", "result", "ready") {
			return errOSLoginCertificate
		}
		if j.write("dispatch", struct {
			Schema, IntentSHA256, AdmissionSHA256 string
			At                                    time.Time
		}{"HostInspectionCredentialDispatchV1", backupHash(j.records["intent"].data), backupHash(j.records["admission"].data), last}) != nil || !fresh() {
			return errOSLoginCertificate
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
		}{"HostInspectionCredentialResultV1", backupHash(certificate), signErr == nil, ended || stageCtx.Err() != nil, dispatched, received}) != nil {
			return errOSLoginCertificate
		}
		if signErr != nil || ended || received.Before(dispatched) || !received.Before(until) {
			return errOSLoginCertificate
		}
		last = received
		if !fresh() {
			return errOSLoginCertificate
		}
		signer, err := ephemeral.CertificateSigner(certificate, profile.Username(), last)
		if err != nil {
			return errOSLoginCertificate
		}
		cert, ok := signer.PublicKey().(*ssh.Certificate)
		if !ok || cert.ValidBefore > uint64(1<<63-1) {
			return errOSLoginCertificate
		}
		expires := j.until
		if end := time.Unix(int64(cert.ValidBefore), 0).UTC(); end.Before(expires) {
			expires = end
		}
		expires = expires.Truncate(time.Second)
		if !last.Before(expires) || !fresh() {
			return errOSLoginCertificate
		}
		completed = last
		cfg := h.boot.grant.Configuration()
		controlRead := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: s.host.Instance.ID, Instance: s.host.Instance.Name, Zone: s.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
		access = hosttransport.Request{ControlRead: &controlRead, SessionKeySHA256: h.boot.grant.SessionKeySHA256(), User: profile.Username(), Stack: s.inputs.StackDirectory, ReleaseSHA256: s.inputs.Executor.BundleSHA256, HostKey: key, Signer: signer, ExpiresAt: expires}
		return nil
	})
	if stageErr != nil || access.Signer == nil {
		return fail()
	}
	now := clock().UTC()
	if ctx.Err() != nil || now.Before(completed) || !now.Before(access.ExpiresAt) || !hostInspectionApprovalMatches(h, a, now) || !j.unchanged() {
		return fail()
	}
	if j.write("ready", struct {
		Schema, ResultSHA256    string
		CompletedAt, ValidUntil time.Time
	}{"HostInspectionCredentialReadyV1", backupHash(j.records["result"].data), now, access.ExpiresAt}) != nil {
		return fail()
	}
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || !finished.Before(access.ExpiresAt) || !hostInspectionApprovalMatches(h, a, finished) || !j.unchanged() {
		return fail()
	}
	return hostInspectionCredential{access: access, journal: j}, nil
}

func (c *ReadClient) issueHostInspectionCredential(ctx context.Context, j *hostInspectionCredentialJournal, owner *control.DeploymentOwnership) (hostInspectionCredential, error) {
	if c == nil || c.boundary == nil || c.clock == nil || j == nil || ctx == nil || ctx.Err() != nil || owner == nil || !hostInspectionApprovalMatches(j.history, j.approval, c.clock().UTC()) {
		return hostInspectionCredential{}, errOSLoginCertificate
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return hostInspectionCredential{}, err
	}
	s := j.history.source
	return j.issue(ctx, owner, c.clock, inspectionCredentialCalls{
		login: func(ctx context.Context) (hostInspectionLoginAdmission, error) {
			return c.readHostInspectionLogin(ctx, j.history, j.approval)
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: c.ObserveBootstrapHostKey,
		sign: func(ctx context.Context, target osloginCertificateTarget) ([]byte, error) {
			return c.boundary.signOSLoginCertificate(ctx, runtime, target)
		},
	})
}

func hostInspectionAccessMatches(h *hostInspectionHistory, access hosttransport.Request, now time.Time) bool {
	if h == nil || !h.current(now) || access.ControlRead == nil || access.HostKey == nil || access.Signer == nil {
		return false
	}
	s := h.source
	cfg := h.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: s.host.Instance.ID, Instance: s.host.Instance.Name, Zone: s.host.Zone, ServiceAccount: s.inputs.ServiceAccount}
	return *access.ControlRead == target && access.SessionKeySHA256 == h.review.SessionKeySHA256 && access.Stack == s.inputs.StackDirectory && access.ReleaseSHA256 == s.inputs.Executor.BundleSHA256 && iamValidUTC(access.ExpiresAt) && access.ExpiresAt.Nanosecond() == 0 && now.Before(access.ExpiresAt) && !access.ExpiresAt.After(h.review.ValidUntil) && access.ExpiresAt.Sub(now) <= 5*time.Minute
}
