// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

type diskGrowthCredentialJournal struct {
	*deploymentWriteJournalFiles
	mu             sync.Mutex
	basis          *diskGrowthBasis
	approval       control.DeploymentApproval
	started, until time.Time
	consumed       bool
	// stage is "" for the resize certificate and "filesystem" for the
	// filesystem step's own certificate (owner decision 2026-12-06).
	stage string
}

// growthCredentialAdmission is the provider evidence a growth certificate is
// admitted by: the execution gate's cloud admission for the resize
// certificate, a fresh read of the resized disk for the filesystem one.
type growthCredentialAdmission interface {
	matches(*diskGrowthBasis, control.DeploymentApproval, time.Time) bool
	JSON() []byte
	observed() time.Time
	expires() time.Time
}

// The credential is process-local. Saved hashes cannot reconstruct a signer.
type diskGrowthCredential struct {
	access  hosttransport.Request
	journal *diskGrowthCredentialJournal
}

func (v diskGrowthCredential) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	j := v.journal
	if j == nil || j.basis != b || j.approval.Scope() != a.Scope() || !j.consumed || !j.unchanged() || len(j.records["ready"].data) == 0 || !b.matchesApproval(a, now) || now.Before(j.started) || !now.Before(v.access.ExpiresAt) || v.access.ExpiresAt.After(j.until) {
		return false
	}
	return v.access.Signer != nil && v.access.HostKey != nil && v.access.Stack == b.source.inputs.StackDirectory && v.access.ReleaseSHA256 == b.source.inputs.Executor.BundleSHA256
}

// diskGrowthCredentialStage bounds issuing the growth credential: its checks
// (login permissions, profile, host key, cloud admission) took over five
// minutes at live provider speed (live-timings growth 1b48df37). The
// certificate itself still lives at most five minutes from signing.
const diskGrowthCredentialStage = 15 * time.Minute

// diskGrowthCertificateHorizon is the latest expiry a certificate signed at
// now may have: five minutes, within the issuing window, whole seconds.
func diskGrowthCertificateHorizon(now, until time.Time) time.Time {
	horizon := now.Add(5 * time.Minute)
	if until.Before(horizon) {
		horizon = until
	}
	return horizon.Truncate(time.Second)
}

func prepareDiskGrowthCredentialJournal(directory control.StateDirectory, b *diskGrowthBasis, a control.DeploymentApproval, stage string, at, until time.Time) (*diskGrowthCredentialJournal, error) {
	if stage != "" && stage != "filesystem" || !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.Sub(at) > diskGrowthCredentialStage || until.After(a.ValidUntil()) || !b.matchesApproval(a, at) {
		return nil, errOSLoginCertificate
	}
	if _, _, err := growthGuestRequest(b, a, diskGrowthCertificateHorizon(at, until), at); err != nil {
		return nil, errOSLoginCertificate
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errOSLoginCertificate
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return nil, errOSLoginCertificate
	}
	j := &diskGrowthCredentialJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-disk-growth-" + a.Scope().OperationID + "-" + strings.TrimPrefix(stage+"-credential", "-"), records: map[string]deploymentLockJournalFile{}}, basis: b, approval: a, started: at, until: until, stage: stage}
	if !j.slotsAbsent("intent", "admission", "dispatch", "result", "ready") {
		return nil, errOSLoginCertificate
	}
	err = j.write("intent", struct {
		Schema, SourceSHA256   string
		Approval               json.RawMessage
		IntendedAt, ValidUntil time.Time
	}{"DiskGrowthCredentialIntentV1", b.sourceSHA, a.JSON(), at, until})
	if err != nil {
		return nil, errOSLoginCertificate
	}
	return j, nil
}

func (j *diskGrowthCredentialJournal) slotsAbsent(kinds ...string) bool {
	for _, kind := range kinds {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

type growthCredentialCalls struct {
	cloud   func(context.Context) (growthCredentialAdmission, error)
	login   func(context.Context) (diskGrowthLoginAdmission, error)
	profile func(context.Context) (OSLoginIdentity, error)
	pin     func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error)
	sign    func(context.Context, osloginCertificateTarget) ([]byte, error)
}

// Reserve before reads, dispatch once under continuous ownership, and persist
// the result before parsing it. An ambiguous outcome permanently consumes this
// journal. Certificate and private-key bytes never enter the durable records.
func (j *diskGrowthCredentialJournal) issue(ctx context.Context, owner *control.DeploymentOwnership, clock func() time.Time, call growthCredentialCalls) (diskGrowthCredential, error) {
	fail := func() (diskGrowthCredential, error) { return diskGrowthCredential{}, errOSLoginCertificate }
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail()
	}
	j.consumed = true
	if ctx == nil || ctx.Err() != nil || owner == nil || clock == nil || call.cloud == nil || call.login == nil || call.profile == nil || call.pin == nil || call.sign == nil || !j.unchanged() || !j.slotsAbsent("admission", "dispatch", "result", "ready") {
		return fail()
	}
	b, a := j.basis, j.approval
	started := clock().UTC()
	if started.Before(j.started) || !started.Before(j.until) || !b.matchesApproval(a, started) {
		return fail()
	}
	var access hosttransport.Request
	var completed time.Time
	// refused names, in fixed text, the check that refused inside the stage.
	var refused string
	refuse := func(stage string, cause ...error) error {
		refused = stage
		for _, c := range cause {
			refused = refusalStage(stage, c)
		}
		return errOSLoginCertificate
	}
	_, stageErr := control.DuringDiskGrowthStage(ctx, owner, a, j.until, func(stageCtx context.Context) error {
		until, last := j.until, started
		// bound names the evidence whose expiry is until.
		bound := "issuing window"
		current := func() bool {
			now := clock().UTC()
			ok := stageCtx.Err() == nil && !now.Before(last) && now.Before(until) && b.matchesApproval(a, now) && j.unchanged()
			last = now
			return ok
		}
		// The cloud admission comes first: the execution gate read it just
		// before issuing. Its slow reads (prices, protection, recovery
		// availability; minutes at live provider speed) keep their longer
		// lifetimes, and it read its three-minute capacity and resize
		// permission last, so they outlive the quick login, profile and
		// host-key reads that follow (live-timings growth d2328626).
		cloud, err := call.cloud(stageCtx)
		switch {
		case err != nil:
			return refuse("cloud admission", err)
		case !current():
			return refuse("cloud admission > " + bound + " expired")
		case cloud.observed().Before(j.started) || !cloud.matches(b, a, last):
			// The admission was read after the credential journal opened.
			return refuse("cloud admission > result")
		}
		if cloud.expires().Before(until) {
			until, bound = cloud.expires(), "cloud admission"
		}
		login, err := call.login(stageCtx)
		if err != nil {
			return refuse("login admission")
		}
		if !current() {
			return refuse("login admission > " + bound + " expired")
		}
		if login.observedAt.Before(started) || !login.matches(b, a, last) {
			return refuse("login admission")
		}
		if login.validUntil.Before(until) {
			until, bound = login.validUntil, "login permissions"
		}
		profile, err := call.profile(stageCtx)
		s := b.source
		if err != nil {
			return refuse("OS Login profile")
		}
		if !current() {
			return refuse("OS Login profile > " + bound + " expired")
		}
		if profile.observedAt.Before(started) || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) {
			return refuse("OS Login profile")
		}
		if profile.validUntil.Before(until) {
			until, bound = profile.validUntil, "OS Login profile"
		}
		_, target, err := growthGuestRequest(b, a, diskGrowthCertificateHorizon(last, j.until), last)
		if err != nil {
			return refuse("guest request")
		}
		pin, err := call.pin(stageCtx, target)
		if err != nil {
			return refuse("host key")
		}
		if !current() {
			return refuse("host key > " + bound + " expired")
		}
		if pin.observedAt.Before(started) || !pin.FreshFor(target, last) {
			return refuse("host key")
		}
		if pin.validUntil.Before(until) {
			until, bound = pin.validUntil, "host key"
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
			return current() && cloud.matches(b, a, last) && login.matches(b, a, last) && profile.FreshFor(target.Account, target.Project, last) && pin.FreshFor(target, last)
		}
		if !signTarget.valid() || !fresh() {
			return refuse("evidence before signing")
		}
		if j.write("admission", struct {
			Schema, PublicKeySHA256, ProfileSHA256, HostKeySHA256 string
			Cloud, Login                                          json.RawMessage
			Target                                                BootstrapHostKeyTarget
			ObservedAt, ValidUntil                                time.Time
		}{"DiskGrowthCredentialAdmissionV1", backupHash(ephemeral.PublicKey()), profile.SHA256(), backupHash(key.Marshal()), cloud.JSON(), login.JSON(), target, last, until}) != nil {
			return refuse("admission record")
		}
		if _, err := owner.Observe(stageCtx); err != nil || !fresh() || !j.slotsAbsent("dispatch", "result", "ready") {
			return refuse("ownership before signing")
		}
		if j.write("dispatch", struct {
			Schema, IntentSHA256, AdmissionSHA256 string
			At                                    time.Time
		}{"DiskGrowthCredentialDispatchV1", backupHash(j.records["intent"].data), backupHash(j.records["admission"].data), last}) != nil || !fresh() {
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
		}{"DiskGrowthCredentialResultV1", backupHash(certificate), signErr == nil, ended || stageCtx.Err() != nil, dispatched, received}) != nil {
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
		// OS Login certificates live at most five minutes (checked when the
		// host transport validates the login certificate).
		expires := diskGrowthCertificateHorizon(dispatched, j.until)
		if end := time.Unix(int64(cert.ValidBefore), 0).UTC(); end.Before(expires) {
			expires = end
		}
		expires = expires.Truncate(time.Second)
		if !last.Before(expires) || !fresh() {
			return refuse("certificate lifetime")
		}
		completed = last
		access = hosttransport.Request{User: profile.Username(), Stack: s.inputs.StackDirectory, ReleaseSHA256: s.inputs.Executor.BundleSHA256, HostKey: key, Signer: signer, ExpiresAt: expires}
		return nil
	})
	if stageErr != nil || access.Signer == nil {
		if refused != "" {
			// Name the ownership supervision outcome too: a read refused because
			// supervision cancelled the stage is otherwise indistinguishable.
			if owned := control.OwnedWorkFailure(stageErr); owned != "" {
				refused += "; " + owned
			}
			return diskGrowthCredential{}, credentialRefusal(refused)
		}
		return fail()
	}
	now := clock().UTC()
	if ctx.Err() != nil || now.Before(completed) || !now.Before(access.ExpiresAt) || !b.matchesApproval(a, now) || !j.unchanged() {
		return fail()
	}
	if j.write("ready", struct {
		Schema, ResultSHA256    string
		CompletedAt, ValidUntil time.Time
	}{"DiskGrowthCredentialReadyV1", backupHash(j.records["result"].data), now, access.ExpiresAt}) != nil {
		return fail()
	}
	return diskGrowthCredential{access: access, journal: j}, nil
}

// cloud is the execution gate's cloud admission, read immediately before:
// issuing never repeats it (the certificate's five minutes start after it).
func (c *ReadClient) issueDiskGrowthCredential(ctx context.Context, j *diskGrowthCredentialJournal, owner *control.DeploymentOwnership, cloud diskGrowthCloudAdmission) (diskGrowthCredential, error) {
	if c == nil || c.boundary == nil || c.clock == nil || j == nil {
		return diskGrowthCredential{}, errOSLoginCertificate
	}
	s := j.basis.source
	return j.issue(ctx, owner, c.clock, growthCredentialCalls{
		cloud: func(context.Context) (growthCredentialAdmission, error) {
			if j.stage != "" {
				return nil, errOSLoginCertificate
			}
			return cloud, nil
		},
		login: func(ctx context.Context) (diskGrowthLoginAdmission, error) {
			return c.readDiskGrowthLogin(ctx, j.basis, j.approval)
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

// issueDiskGrowthFilesystemCredential issues the filesystem step's own
// certificate after the resize is confirmed (owner decision 2026-12-06),
// admitted by a fresh read of the resized disk instead of the cost and
// recovery cloud admission, which guarded the completed resize.
func (c *ReadClient) issueDiskGrowthFilesystemCredential(ctx context.Context, j *diskGrowthCredentialJournal, owner *control.DeploymentOwnership, resized diskGrowthResizeConfirmation) (diskGrowthCredential, error) {
	if c == nil || c.boundary == nil || c.clock == nil || j == nil {
		return diskGrowthCredential{}, errOSLoginCertificate
	}
	s := j.basis.source
	return j.issue(ctx, owner, c.clock, growthCredentialCalls{
		cloud: func(ctx context.Context) (growthCredentialAdmission, error) {
			if j.stage != "filesystem" {
				return nil, errOSLoginCertificate
			}
			return c.readDiskGrowthResizedAdmission(ctx, j.basis, j.approval, resized)
		},
		login: func(ctx context.Context) (diskGrowthLoginAdmission, error) {
			return c.readDiskGrowthLogin(ctx, j.basis, j.approval)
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
