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
	"net"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

var errDeploymentHostInstallation = errors.New("host installation incomplete; preserve original records and investigate; do not retry")

type deploymentHostInstaller struct {
	revalidations uint32
	// p is the deployment apply that owns this stage; env is the narrower
	// environment the shared stage methods use (p itself, or a restore target).
	p            *approvedPrivateNetwork
	env          hostStageEnvironment
	inputs       provision.HostBootstrapInputs
	journal      *deploymentWriteJournalFiles
	requestID    string
	deadline     time.Time
	request      hosttransport.BootstrapRequest
	pin          BootstrapHostKeyTarget
	host         ssh.PublicKey
	outcome      hosttransport.BootstrapOutcome
	verification hosttransport.BootstrapVerification
	// unreachable says why no tunnel reached the new VM, for the operator.
	unreachable string
	dispatch    *hosttransport.BootstrapReview
	// signLast makes authorizeFor run the full revalidation itself, after the
	// host key is present and immediately before signing, so nothing slow sits
	// between the five-minute certificate and its connection. signedFresh
	// marks a certificate signed straight after that revalidation; the next
	// pre-dispatch record and connection use it instead of revalidating again.
	// Live attempt 175: two full revalidations after signing took 2 m 47 s at
	// provider speed and the 128 MB upload ran out of certificate time.
	signLast    bool
	signedFresh bool
}

// installHost continues only this process's original VM and verified host grant.
// Artifacts must also be checked before creating resources by the final CLI
// workflow. This continuation rechecks the exact bytes immediately before use.
func (r *approvedDeploymentPrerequisites) installHost(ctx context.Context, executable, archive, key []byte) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return nil, errDeploymentHostInstallation
	}
	p := r.provider
	p.mu.Lock()
	if p.failed || p.hostInstaller != nil || p.phase != "host-read-binding-verified" || len(r.HostReadBinding.JSON()) == 0 || len(r.Instance.JSON()) == 0 {
		p.mu.Unlock()
		return nil, errDeploymentHostInstallation
	}
	s := &deploymentHostInstaller{p: p, env: p}
	p.hostInstaller = s
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	c := p.owner.store.read
	s.inputs, err = p.plan.HostBootstrap(c.clock().UTC())
	if err != nil {
		return nil, err
	}
	executable, archive, key = bytes.Clone(executable), bytes.Clone(archive), bytes.Clone(key)
	review, err := provision.ReviewHostExecutor(ctx, executable, archive, key, s.inputs.Executor.BootstrapSHA256, s.inputs.Executor.ReleaseKeySHA256)
	if err != nil || review != s.inputs.Executor {
		return nil, errDeploymentHostInstallation
	}
	if s.inputs.Project != p.instanceTarget.Project || s.inputs.Zone != p.instanceTarget.Zone || s.inputs.Instance != p.instanceSubmission.instanceName {
		return nil, errDeploymentHostInstallation
	}
	approval := p.owner.storage.gate.approval
	s.deadline = c.clock().UTC().Add(hostStageLifetime)
	if approval.ValidUntil().Before(s.deadline) {
		s.deadline = approval.ValidUntil()
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, errDeploymentHostInstallation
	}
	nonce[6] = (nonce[6] & 15) | 64
	nonce[8] = (nonce[8] & 63) | 128
	s.requestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	s.pin = BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.inputs.Zone, Name: s.inputs.Instance, InstanceID: p.instanceObservation.identity.ID, CreatedAt: p.instanceObservation.identity.CreatedAt, Nonce: s.inputs.Nonce}
	owner, workErr := control.DuringDeploymentHostInstallation(ctx, p.owner.binding, approval, r.HostReadBinding, s.deadline, func(workCtx context.Context) error {
		return s.install(workCtx, executable, archive, key, r.HostReadBinding.JSON())
	})
	response, _ = json.Marshal(s.outcome)
	if workErr != nil {
		// The owned work reports only that its callback failed.
		if s.unreachable != "" {
			return response, refusalError{workErr, s.unreachable}
		}
		return response, workErr
	}
	if s.journal == nil || s.outcome.Receipt == nil || !s.journal.unchanged() || ctx.Err() != nil || !owner.FreshAt(c.clock().UTC()) {
		return response, errDeploymentHostInstallation
	}
	completed := struct {
		Schema       string
		Verification hosttransport.BootstrapVerification
		Ownership    json.RawMessage
	}{"DeploymentHostInstallationVerifiedV1", s.verification, owner.JSON()}
	if err = s.journal.write("verified", completed); err != nil {
		return response, err
	}
	r.HostInstallation, _ = json.Marshal(completed)
	p.mu.Lock()
	p.phase = "host-installed"
	p.mu.Unlock()
	return bytes.Clone(r.HostInstallation), nil
}

func (s *deploymentHostInstaller) install(ctx context.Context, executable, archive, key []byte, grant []byte) error {
	directory := s.env.stageDirectory()
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return errDeploymentHostInstallation
	}
	s.journal = &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-install-" + s.env.stageOperation().OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "transport-failure", "readback-sign-intent", "readback-sign-result", "readback", "verified"} {
		if _, err := os.Lstat(s.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return errDeploymentHostInstallation
		}
	}
	if err = s.journal.write("intent", struct {
		Schema      string
		Inputs      provision.HostBootstrapInputs
		OriginalVM  ComputeIdentity
		GrantSHA256 string
		Deadline    time.Time
	}{"DeploymentHostInstallationIntentV1", s.inputs, s.env.stageVM(), backupHash(grant), s.deadline}); err != nil {
		return err
	}
	if err = s.revalidate(ctx); err != nil {
		return err
	}
	if err = s.awaitHostConnection(ctx); err != nil {
		return err
	}
	s.signLast = true
	if err = s.authorize(ctx); err != nil {
		return err
	}
	// The host connection is opened only after the pre-dispatch record
	// (BeforeBootstrap), so its provider revalidation never keeps an
	// unauthenticated SSH connection waiting on the host.
	s.outcome, err = hosttransport.InstallBootstrap(ctx, s.connect, s.request, executable, archive, key, s)
	if writeErr := s.journal.write("outcome", s.outcome); writeErr != nil {
		return writeErr
	}
	if failure := hosttransport.SessionFailure(err); failure != nil {
		if writeErr := s.journal.write("transport-failure", failure); writeErr != nil {
			return writeErr
		}
	}
	if err != nil || s.outcome.Receipt == nil {
		return errDeploymentHostInstallation
	}
	// Revalidation can outlast the installation certificate. Obtain a separate
	// bounded read-only session, retaining the original dispatch and receipt.
	original := s.request
	if err = s.authorizeFor(ctx, "readback-"); err != nil {
		return err
	}
	stream, err := s.connect(ctx)
	if err != nil {
		return err
	}
	s.verification, err = hosttransport.VerifyBootstrapInstallationWithAccess(ctx, stream, original, s.request.SSH, *s.outcome.Receipt, s.inputs.Executor.ReleaseKeySHA256, s.inputs.Executor.SignatureSHA256, s.inputs.Executor.Files)
	if writeErr := s.journal.write("readback", struct {
		Verification hosttransport.BootstrapVerification
		Succeeded    bool
		Failure      *hosttransport.SessionFailureEvidence `json:",omitempty"`
	}{s.verification, err == nil, hosttransport.SessionFailure(err)}); writeErr != nil {
		return writeErr
	}
	if err != nil {
		return err
	}
	return s.revalidate(ctx)
}

// Host preparation has one installation certificate and a separate read-only
// verification certificate. Each signing attempt has its own durable journal.
func (s *deploymentHostInstaller) authorize(ctx context.Context) error {
	return s.authorizeFor(ctx, "")
}

// The VM announces its host key only after it fetched the pinned
// ctrldb-bootstrap, which needs the host read grant created just before this
// stage. Bounded by wall time; tests shorten it.
var (
	bootstrapAnnouncementWait     = 20 * time.Minute
	bootstrapAnnouncementInterval = 15 * time.Second
)

// A tunnel can start and still never reach the VM. In two live deployments (1
// and 2 January 2027) the operator's gcloud ran on an unsupported Python and
// crashed when it opened the tunnel, and the first of them spent its only
// installation attempt on it. IAP or a new firewall rule may also need time.
// Tests shorten both.
var (
	hostConnectionWait     = 10 * time.Minute
	hostConnectionInterval = 15 * time.Second
)

// awaitHostConnection waits until a tunnel reaches the new VM's SSH server,
// before any certificate is requested or any command is dispatched. A probe
// changes nothing, so it may be repeated; the installation itself still runs
// once.
func (s *deploymentHostInstaller) awaitHostConnection(ctx context.Context) error {
	until := time.Now().Add(hostConnectionWait)
	var tunnel *iapStream
	dial := func(ctx context.Context) (net.Conn, error) {
		stream, err := s.env.stageClient().boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.inputs.Zone, s.inputs.Instance}, time.Now().UTC().Add(time.Minute))
		if err != nil {
			return nil, err
		}
		tunnel = stream
		return stream, nil
	}
	for {
		if hosttransport.ProbeHost(ctx, dial) == nil {
			return nil
		}
		if ctx.Err() != nil || !s.env.stageCurrent(ctx) || !time.Now().Add(hostConnectionInterval).Before(until) {
			last := "did not start"
			if tunnel != nil {
				last = tunnel.exitSummary()
			}
			s.unreachable = "no tunnel reached the new VM's SSH server; the last gcloud tunnel " + last + "; check that gcloud compute start-iap-tunnel works with this CLOUDSDK_CONFIG"
			return refusalError{errDeploymentHostInstallation, s.unreachable}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(hostConnectionInterval):
		}
	}
}

// awaitBootstrapHostKey repeats the full serial observation until the first
// announcement is present, the stage's authority lapses, or the wait ends. It
// never accepts a partial or changed record: each attempt is independent.
func (s *deploymentHostInstaller) awaitBootstrapHostKey(ctx context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
	return awaitAnnouncement(ctx, t, s.env.stageClient().ObserveBootstrapHostKey, s.env.stageCurrent, bootstrapAnnouncementWait, bootstrapAnnouncementInterval)
}

// awaitAnnouncement repeats observe until it succeeds, the context ends, the
// stage's authority lapses (current), or the next attempt would start after wait.
func awaitAnnouncement(ctx context.Context, t BootstrapHostKeyTarget, observe func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error), current func(context.Context) bool, wait, interval time.Duration) (BootstrapHostKeyObservation, error) {
	until := time.Now().Add(wait)
	for {
		pin, err := observe(ctx, t)
		if err == nil || ctx.Err() != nil || !current(ctx) || !time.Now().Add(interval).Before(until) {
			return pin, err
		}
		select {
		case <-ctx.Done():
			return BootstrapHostKeyObservation{}, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (s *deploymentHostInstaller) authorizeFor(ctx context.Context, prefix string) error {
	if prefix != "" && prefix != "readback-" {
		return errDeploymentHostInstallation
	}
	c := s.env.stageClient()
	controlRead, err := s.env.stageControlRead(s)
	if err != nil {
		return err
	}
	observe := c.ObserveBootstrapHostKey
	if prefix == "" {
		observe = s.awaitBootstrapHostKey
	}
	pin, err := observe(ctx, s.pin)
	if err != nil {
		return err
	}
	s.signedFresh = false
	if s.signLast {
		if err = s.revalidate(ctx); err != nil {
			return err
		}
		// The revalidation may take minutes; observe the host key again so its
		// evidence is as fresh as the login profile read next.
		if pin, err = c.ObserveBootstrapHostKey(ctx, s.pin); err != nil {
			return err
		}
	}
	// Read the OS Login profile only once the host key is present: profile
	// evidence lives one minute, and the first-boot wait can take longer.
	profile, err := c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
	if err != nil {
		return err
	}
	host, err := pin.PublicKey()
	if err != nil {
		return err
	}
	if s.host != nil && !bytes.Equal(s.host.Marshal(), host.Marshal()) {
		return errDeploymentHostInstallation
	}
	s.host = host
	login, err := hosttransport.NewLoginKey()
	if err != nil {
		return err
	}
	target := osloginCertificateTarget{Account: s.inputs.Account, Project: s.inputs.Project, Region: s.inputs.Region, Zone: s.inputs.Zone, InstanceID: s.pin.InstanceID, ServiceAccount: s.inputs.ServiceAccount, PublicKey: string(login.PublicKey())}
	now := c.clock().UTC()
	switch {
	case !target.valid():
		return refusalError{errDeploymentHostInstallation, "authorization > certificate target"}
	case !profile.FreshFor(s.inputs.Account, s.inputs.Project, now):
		return refusalError{errDeploymentHostInstallation, "authorization > login profile"}
	case !pin.FreshFor(s.pin, now):
		return refusalError{errDeploymentHostInstallation, "authorization > host key"}
	case !s.env.stageCurrent(ctx):
		return refusalError{errDeploymentHostInstallation, "authorization > ownership or approval"}
	}
	if err = s.journal.write(prefix+"sign-intent", struct {
		Schema, PublicKeySHA256, ProfileSHA256 string
		Target                                 BootstrapHostKeyTarget
		ControlRead                            *hosttransport.ControlReadTarget
		At                                     time.Time
	}{"DeploymentHostCertificateIntentV1", backupHash(login.PublicKey()), profile.SHA256(), s.pin, controlRead, now}); err != nil {
		return err
	}
	if !s.journal.unchanged() || !s.env.stageCurrent(ctx) {
		return errDeploymentHostInstallation
	}
	certificate, signErr := c.signOSLoginCertificate(ctx, target)
	if err = s.journal.write(prefix+"sign-result", struct {
		Schema            string
		Succeeded         bool
		CertificateSHA256 string
		At                time.Time
	}{"DeploymentHostCertificateResultV1", signErr == nil, backupHash(certificate), c.clock().UTC()}); err != nil {
		return err
	}
	if signErr != nil {
		return signErr
	}
	signer, err := login.CertificateSigner(certificate, profile.Username(), c.clock().UTC())
	if err != nil {
		return err
	}
	cert, ok := signer.PublicKey().(*ssh.Certificate)
	if !ok || cert.ValidBefore > uint64(1<<63-1) {
		return errDeploymentHostInstallation
	}
	expires := s.deadline
	if end := time.Unix(int64(cert.ValidBefore), 0).UTC(); end.Before(expires) {
		expires = end
	}
	s.request = hosttransport.BootstrapRequest{OperationID: s.env.stageOperation().OperationID, Project: s.inputs.Project, Zone: s.inputs.Zone, InstanceID: s.pin.InstanceID, BootstrapSHA256: s.inputs.Executor.BootstrapSHA256, SSH: hosttransport.Request{ControlRead: controlRead, User: profile.Username(), Stack: s.inputs.StackDirectory, ReleaseSHA256: s.inputs.Executor.BundleSHA256, HostKey: s.host, Signer: signer, ExpiresAt: expires.UTC().Truncate(time.Second)}}
	s.signedFresh = s.signLast
	return nil
}

func (s *deploymentHostInstaller) connect(ctx context.Context) (net.Conn, error) {
	fresh := s.signedFresh
	s.signedFresh = false
	if !fresh {
		if err := s.revalidate(ctx); err != nil {
			return nil, err
		}
	}
	c := s.env.stageClient()
	current, err := c.ObserveBootstrapHostKey(ctx, s.pin)
	if err != nil {
		return nil, err
	}
	key, err := current.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), s.host.Marshal()) || !s.journal.unchanged() || !s.env.stageCurrent(ctx) {
		return nil, errDeploymentHostInstallation
	}
	return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.inputs.Zone, s.inputs.Instance}, s.request.SSH.ExpiresAt)
}

func (s *deploymentHostInstaller) BeforeBootstrap(ctx context.Context, r hosttransport.BootstrapReview) error {
	e := s.inputs.Executor
	if s.dispatch != nil || r.Schema != "HostBootstrapDispatchV1" || r.OperationID != s.request.OperationID || r.Project != s.inputs.Project || r.Zone != s.inputs.Zone || r.InstanceID != s.pin.InstanceID || r.Stack != s.inputs.StackDirectory || r.BootstrapSHA256 != e.BootstrapSHA256 || r.BundleSHA256 != e.BundleSHA256 || r.ArchiveSHA256 != e.ArchiveSHA256 || r.ExpiresAt != s.request.SSH.ExpiresAt {
		return errDeploymentHostInstallation
	}
	if !s.signedFresh {
		if err := s.revalidate(ctx); err != nil {
			return err
		}
	}
	if err := s.journal.write("dispatch", r); err != nil {
		return err
	}
	s.dispatch = &r
	if !s.env.stageCurrent(ctx) {
		return errDeploymentHostInstallation
	}
	return nil
}
func (s *deploymentHostInstaller) RecordBootstrapResult(_ context.Context, r hosttransport.BootstrapReview, receipt hosttransport.BootstrapReceipt) error {
	if s.dispatch == nil || *s.dispatch != r {
		return errDeploymentHostInstallation
	}
	return s.journal.write("receipt", receipt)
}
