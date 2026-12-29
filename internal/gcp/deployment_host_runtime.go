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
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errDeploymentHostRuntime = errors.New("host runtime staging incomplete; preserve original records and investigate; do not retry")

type deploymentHostRuntime struct {
	access *deploymentHostInstaller
	// prior reports that the predecessor stage records are unchanged.
	prior        func() bool
	volume       []byte
	request      hostoperation.RuntimeTransferRequest
	payload      hosttransport.RuntimePayload
	dispatch     *hosttransport.RuntimeReview
	outcome      hosttransport.RuntimeOutcome
	verification hostoperation.RuntimeTransferReceipt
}

func (s *deploymentHostRuntime) priorUnchanged() bool {
	if s == nil || s.access == nil || s.access.p == nil {
		return false
	}
	v := s.access.p.hostVolume
	return v != nil && v.priorUnchanged() && v.access.journal != nil && v.access.journal.unchanged() && len(s.volume) != 0 && bytes.Equal(v.access.journal.records["verified"].data, s.volume)
}

// stageRuntime uses a locally reviewed tree and the original installation/volume.
// The final CLI must review that tree before creating any cloud resources.
func (r *approvedDeploymentPrerequisites) stageRuntime(ctx context.Context, payload hosttransport.RuntimePayload) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || payload == nil || payload.SHA256() != hostruntime.CatalogSHA256() || payload.Size() != hostruntime.TransferSize() || payload.Revalidate(ctx) != nil {
		return nil, errDeploymentHostRuntime
	}
	p := r.provider
	p.mu.Lock()
	if p.failed || p.hostRuntime != nil || p.phase != "host-volume-verified" || p.hostVolume == nil || p.hostInstaller == nil || len(r.HostReadBinding.JSON()) == 0 {
		p.mu.Unlock()
		return nil, errDeploymentHostRuntime
	}
	s := &deploymentHostRuntime{access: &deploymentHostInstaller{p: p, env: p, host: p.hostInstaller.host}, volume: bytes.Clone(r.HostVolume), payload: payload}
	s.prior = s.priorUnchanged
	p.hostRuntime = s
	p.mu.Unlock()
	defer func() {
		s.payload = nil
		if err != nil {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	if !s.priorUnchanged() {
		return nil, errDeploymentHostRuntime
	}
	a, c := s.access, p.owner.store.read
	a.inputs, err = p.plan.HostBootstrap(c.clock().UTC())
	if err != nil || a.inputs != p.hostInstaller.inputs {
		return nil, errDeploymentHostRuntime
	}
	approval := p.owner.storage.gate.approval
	a.deadline = c.clock().UTC().Add(hostStageLifetime)
	if approval.ValidUntil().Before(a.deadline) {
		a.deadline = approval.ValidUntil()
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	a.requestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	a.pin = p.hostInstaller.pin
	s.request = hostoperation.RuntimeTransferRequest{Schema: "HostRuntimeTransferV1", OperationID: approval.Scope().OperationID, Project: a.inputs.Project, Zone: a.inputs.Zone, InstanceID: a.pin.InstanceID, BootDevice: a.inputs.Instance + "-boot", DataDevice: a.inputs.DataDevice, Stack: a.inputs.StackDirectory, BundleSHA256: a.inputs.Executor.BundleSHA256, CatalogSHA256: hostruntime.CatalogSHA256()}
	owner, workErr := control.DuringDeploymentHostInstallation(ctx, p.owner.binding, approval, r.HostReadBinding, a.deadline, s.stage)
	response, _ = json.Marshal(s.outcome)
	if workErr != nil {
		return response, workErr
	}
	if !s.priorUnchanged() || a.journal == nil || !a.journal.unchanged() || s.outcome.Receipt == nil || s.verification.Schema != "HostRuntimeVerifiedV1" || !owner.FreshAt(c.clock().UTC()) || ctx.Err() != nil {
		return response, errDeploymentHostRuntime
	}
	completed := struct {
		Schema       string
		Request      hostoperation.RuntimeTransferRequest
		Verification hostoperation.RuntimeTransferReceipt
		Ownership    json.RawMessage
	}{"DeploymentHostRuntimeVerifiedV1", s.request, s.verification, owner.JSON()}
	if err := a.journal.write("verified", completed); err != nil {
		return response, err
	}
	r.HostRuntime, _ = json.Marshal(completed)
	p.mu.Lock()
	p.phase = "host-runtime-staged"
	p.mu.Unlock()
	return bytes.Clone(r.HostRuntime), nil
}
func (s *deploymentHostRuntime) stage(ctx context.Context) error {
	a := s.access
	directory := a.env.stageDirectory()
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return errDeploymentHostRuntime
	}
	a.journal = &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-runtime-" + s.request.OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "readback-sign-intent", "readback-sign-result", "readback", "verified"} {
		if _, err := os.Lstat(a.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return errDeploymentHostRuntime
		}
	}
	if err := a.journal.write("intent", struct {
		Schema, VolumeSHA256 string
		Request              hostoperation.RuntimeTransferRequest
		Bytes                int64
		Deadline             time.Time
	}{"DeploymentHostRuntimeIntentV1", backupHash(s.volume), s.request, s.payload.Size(), a.deadline}); err != nil {
		return err
	}
	if err := a.revalidate(ctx); err != nil {
		return err
	}
	if err := a.authorize(ctx); err != nil {
		return err
	}
	s.request.ExpiresAt = a.request.SSH.ExpiresAt
	// Connected only after the pre-dispatch record (see InstallBootstrap).
	s.outcome, err = hosttransport.StageRuntime(ctx, a.connect, a.request.SSH, s.request, s.payload, s)
	if writeErr := a.journal.write("outcome", s.outcome); writeErr != nil {
		return writeErr
	}
	if err != nil || s.outcome.Receipt == nil {
		return errDeploymentHostRuntime
	}
	// Revalidation and the host-key check can outlast the ~5-minute transfer
	// certificate at live latency (attempt44, 2026-10-17). Obtain a separate
	// bounded read-only session, retaining the original request and receipt,
	// exactly as installation readback does.
	original := a.request.SSH
	if err = a.revalidate(ctx); err != nil {
		return err
	}
	if err = a.authorizeFor(ctx, "readback-"); err != nil {
		return err
	}
	stream, err := a.connect(ctx)
	if err != nil {
		return err
	}
	s.verification, err = hosttransport.VerifyRuntimeWithAccess(ctx, stream, original, a.request.SSH, s.request, *s.outcome.Receipt)
	if writeErr := a.journal.write("readback", struct {
		Verification hostoperation.RuntimeTransferReceipt
		Succeeded    bool
	}{s.verification, err == nil}); writeErr != nil {
		return writeErr
	}
	if err != nil {
		return err
	}
	return a.revalidate(ctx)
}
func (s *deploymentHostRuntime) BeforeRuntime(ctx context.Context, r hosttransport.RuntimeReview) error {
	a := s.access
	if s.dispatch != nil || r.Request != s.request || r.Bytes != hostruntime.TransferSize() || r.User != a.request.SSH.User || r.HostKeySHA256 != backupHash(a.host.Marshal()) || s.prior == nil || !s.prior() {
		return errDeploymentHostRuntime
	}
	if err := a.revalidate(ctx); err != nil {
		return err
	}
	if err := a.journal.write("dispatch", r); err != nil {
		return err
	}
	s.dispatch = &r
	if !a.env.stageCurrent(ctx) {
		return errDeploymentHostRuntime
	}
	return nil
}
func (s *deploymentHostRuntime) RecordRuntimeResult(_ context.Context, r hosttransport.RuntimeReview, receipt hostoperation.RuntimeTransferReceipt) error {
	if s.dispatch == nil || *s.dispatch != r {
		return errDeploymentHostRuntime
	}
	return s.access.journal.write("receipt", receipt)
}
