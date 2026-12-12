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
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errDeploymentHostVolume = errors.New("deployment data volume incomplete; preserve original records and investigate; do not retry")

type deploymentHostVolume struct {
	access *deploymentHostInstaller
	// prior reports that the predecessor stage records are unchanged.
	prior        func() bool
	installation []byte
	request      hosttransport.VolumeRequest
	dispatch     *hosttransport.VolumeReview
	outcome      hosttransport.VolumeOutcome
	verification hosttransport.VolumeReceipt
}

func (s *deploymentHostVolume) priorUnchanged() bool {
	if s == nil || s.access == nil || s.access.p == nil {
		return false
	}
	installed := s.access.p.hostInstaller
	return installed != nil && installed != s.access && installed.journal != nil && installed.journal.unchanged() && len(s.installation) != 0 && bytes.Equal(installed.journal.records["verified"].data, s.installation)
}

// prepareVolume continues only the original installed VM, new blank data disk,
// and original attachment. Saved receipts cannot reconstruct this capability.
func (r *approvedDeploymentPrerequisites) prepareVolume(ctx context.Context) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return nil, errDeploymentHostVolume
	}
	p := r.provider
	p.mu.Lock()
	if p.failed || p.hostVolume != nil || p.phase != "host-installed" || p.hostInstaller == nil || len(r.HostReadBinding.JSON()) == 0 {
		p.mu.Unlock()
		return nil, errDeploymentHostVolume
	}
	s := &deploymentHostVolume{access: &deploymentHostInstaller{p: p, env: p, host: p.hostInstaller.host}, installation: bytes.Clone(r.HostInstallation)}
	s.prior = s.priorUnchanged
	p.hostVolume = s
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	if !s.priorUnchanged() {
		return nil, errDeploymentHostVolume
	}
	c := p.owner.store.read
	a := s.access
	a.inputs, err = p.plan.HostBootstrap(c.clock().UTC())
	if err != nil || a.inputs != p.hostInstaller.inputs {
		return nil, errDeploymentHostVolume
	}
	disk, ok := p.disks["data-disk"]
	var body provisionedDiskBody
	if !ok || json.Unmarshal(disk.request.Body, &body) != nil || body.Name != a.inputs.DataDisk || body.SizeGb != strconv.FormatInt(a.inputs.DataSizeGiB, 10) || body.SourceImage != "" || disk.submission.diskName != body.Name || disk.submission.diskID != p.instanceTarget.DataDiskID || disk.submission.diskID == p.instanceTarget.BootDiskID || !validNetworkID(disk.submission.diskID) {
		return nil, errDeploymentHostVolume
	}
	approval := p.owner.storage.gate.approval
	a.deadline = c.clock().UTC().Add(hostStageLifetime)
	if approval.ValidUntil().Before(a.deadline) {
		a.deadline = approval.ValidUntil()
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errDeploymentHostVolume
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	a.requestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	a.pin = p.hostInstaller.pin
	s.request = hosttransport.VolumeRequest{Schema: "HostVolumeRequestV1", OperationID: approval.Scope().OperationID, Project: a.inputs.Project, Zone: a.inputs.Zone, InstanceID: a.pin.InstanceID, DiskID: disk.submission.diskID, DeviceName: a.inputs.DataDevice, SizeBytes: a.inputs.DataSizeGiB << 30, Stack: a.inputs.StackDirectory, MountPoint: a.inputs.DataMount, FilesystemUUID: a.requestID}
	owner, workErr := control.DuringDeploymentHostInstallation(ctx, p.owner.binding, approval, r.HostReadBinding, a.deadline, s.prepare)
	response, _ = json.Marshal(s.outcome)
	if workErr != nil {
		return response, workErr
	}
	if !s.priorUnchanged() || a.journal == nil || !a.journal.unchanged() || s.outcome.Receipt == nil || s.verification.Schema != "HostVolumeVerifiedV1" || !owner.FreshAt(c.clock().UTC()) || ctx.Err() != nil {
		return response, errDeploymentHostVolume
	}
	completed := struct {
		Schema       string
		Request      hosttransport.VolumeRequest
		Verification hosttransport.VolumeReceipt
		Ownership    json.RawMessage
	}{"DeploymentHostVolumeVerifiedV1", s.request, s.verification, owner.JSON()}
	if err := a.journal.write("verified", completed); err != nil {
		return response, err
	}
	r.HostVolume, _ = json.Marshal(completed)
	p.mu.Lock()
	p.phase = "host-volume-verified"
	p.mu.Unlock()
	return bytes.Clone(r.HostVolume), nil
}

func (s *deploymentHostVolume) prepare(ctx context.Context) error {
	a := s.access
	directory := a.env.stageDirectory()
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return errDeploymentHostVolume
	}
	a.journal = &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-volume-" + s.request.OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "transport-failure", "readback", "verified"} {
		if _, err := os.Lstat(a.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return errDeploymentHostVolume
		}
	}
	if err := a.journal.write("intent", struct {
		Schema, InstallationSHA256 string
		Request                    hosttransport.VolumeRequest
		Deadline                   time.Time
	}{"DeploymentHostVolumeIntentV1", backupHash(s.installation), s.request, a.deadline}); err != nil {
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
	s.outcome, err = hosttransport.PrepareVolume(ctx, a.connect, a.request.SSH, s.request, s)
	if writeErr := a.journal.write("outcome", s.outcome); writeErr != nil {
		return writeErr
	}
	if failure := hosttransport.SessionFailure(err); failure != nil {
		if writeErr := a.journal.write("transport-failure", failure); writeErr != nil {
			return writeErr
		}
	}
	if err != nil || s.outcome.Receipt == nil {
		return errDeploymentHostVolume
	}
	stream, err := a.connect(ctx)
	if err != nil {
		return err
	}
	s.verification, err = hosttransport.VerifyVolume(ctx, stream, a.request.SSH, s.request, *s.outcome.Receipt)
	if writeErr := a.journal.write("readback", struct {
		Verification hosttransport.VolumeReceipt
		Succeeded    bool
		Failure      *hosttransport.SessionFailureEvidence `json:",omitempty"`
	}{s.verification, err == nil, hosttransport.SessionFailure(err)}); writeErr != nil {
		return writeErr
	}
	if err != nil {
		return err
	}
	return a.revalidate(ctx)
}

func (s *deploymentHostVolume) BeforeVolume(ctx context.Context, review hosttransport.VolumeReview) error {
	if s.dispatch != nil || review.Request != s.request || s.prior == nil || !s.prior() || review.ProgramSHA256 == "" {
		return errDeploymentHostVolume
	}
	if err := s.access.revalidate(ctx); err != nil {
		return err
	}
	if err := s.access.journal.write("dispatch", review); err != nil {
		return err
	}
	s.dispatch = &review
	if !s.access.env.stageCurrent(ctx) {
		return errDeploymentHostVolume
	}
	return nil
}

func (s *deploymentHostVolume) RecordVolumeResult(_ context.Context, review hosttransport.VolumeReview, receipt hosttransport.VolumeReceipt) error {
	if s.dispatch == nil || *s.dispatch != review {
		return errDeploymentHostVolume
	}
	return s.access.journal.write("receipt", receipt)
}
