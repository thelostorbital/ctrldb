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
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// DeploymentDiskGrowthOptions binds execution to the exact saved forecasts
// approved by grow-approve. No new approval is inferred from current prices.
type DeploymentDiskGrowthOptions struct {
	Approval                           control.DeploymentApproval
	Directory                          control.StateDirectory
	CurrentForecast, IncrementForecast []byte
	Holder                             control.BootstrapHolderV1
	Version                            string
	Progress                           func(string)
}

// DeploymentDiskGrowthResult reports verified growth. Released becomes true
// only after the release and its completion record have both succeeded.
type DeploymentDiskGrowthResult struct {
	OperationID      string                            `json:"operationId"`
	DiskID           string                            `json:"diskId"`
	OldSizeGiB       int64                             `json:"oldSizeGiB"`
	NewSizeGiB       int64                             `json:"newSizeGiB"`
	ResizeSHA256     string                            `json:"resizeSha256"`
	FilesystemSHA256 string                            `json:"filesystemSha256"`
	Receipt          hosttransport.VolumeGrowthReceipt `json:"receipt"`
	Released         bool                              `json:"released"`
}

type deploymentDiskGrowthCompletionRecord struct {
	Schema, OperationID, ReleasedSHA256 string
	Released                            control.ProviderObjectDescriptorV1
	Outcome                             DeploymentDiskGrowthResult
	CompletedAt                         time.Time
}

// GrowDeploymentDisk performs the first growth of the original data disk.
// Each stage is single attempt and continuously owned. Failure preserves the
// held lock and all available evidence; it never retries resize or XFS growth.
func (c *ReadClient) GrowDeploymentDisk(ctx context.Context, o DeploymentDiskGrowthOptions) (result DeploymentDiskGrowthResult, err error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || o.Version == "" {
		return result, errDiskResize
	}
	review, err := o.Approval.ReviewedDiskGrowth()
	if err != nil || !o.Approval.ValidAt(c.clock().UTC()) {
		return result, errDiskResize
	}
	basis, err := readDiskGrowthBasis(o.Directory, review.ApplyOperationID, review.RecoveryOperationID, c.clock().UTC())
	if err != nil {
		return result, errDiskResize
	}
	monthly, increment := bytes.Clone(o.CurrentForecast), bytes.Clone(o.IncrementForecast)
	if _, err := approvedGrowthWorkload(basis, o.Approval, monthly, increment, c.clock().UTC()); err != nil {
		return result, errDiskResize
	}
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return result, errDiskResize
	}
	requestID[6] = requestID[6]&0x0f | 0x40
	requestID[8] = requestID[8]&0x3f | 0x80
	target := sdkDiskResizeTarget{Account: review.Account, Project: review.Project, Zone: review.Zone, DiskID: review.DataDisk.ID, DiskName: review.DataDisk.Name, OldSizeGiB: review.OldSizeGiB, NewSizeGiB: review.NewSizeGiB, RequestID: fmt.Sprintf("%x-%x-%x-%x-%x", requestID[:4], requestID[4:6], requestID[6:8], requestID[8:10], requestID[10:])}
	if !target.valid() {
		return result, errDiskResize
	}
	// Guest checks and the filesystem growth run over IAP tunnels. Check the
	// local gcloud before the lock, the credential journal or the certificate.
	if err := c.boundary.pinTunnelAtEntry(ctx); err != nil {
		return result, fmt.Errorf("%w: %w", errDiskResize, err)
	}
	progress := func(stage string) {
		if o.Progress != nil {
			o.Progress(stage)
		}
	}
	c.reuseIdentities()
	progress("control storage and environment ownership")
	storage, err := openReleasedDeploymentStorage(c, o.Approval, o.Directory)
	if err != nil {
		return result, err
	}
	owner, err := acquireReleasedDeploymentOwnership(ctx, storage, o.Holder, o.Version)
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			_ = owner.manager.Stop(context.Background())
		}
	}()
	progress("recovery, costs and short-lived host credential")
	at := c.clock().UTC()
	until := at.Add(diskGrowthCredentialStage)
	if o.Approval.ValidUntil().Before(until) {
		until = o.Approval.ValidUntil()
	}
	until = until.Truncate(time.Second)
	credentialJournal, err := prepareDiskGrowthCredentialJournal(o.Directory, basis, o.Approval, "", at, until)
	if err != nil {
		return result, err
	}
	// The certificate is issued inside the execution gate, after its cloud
	// admission (over three minutes at live provider speed), so its five
	// minutes cover only the guest checks, resize and filesystem growth.
	gate, err := newDiskGrowthExecutionGate(c, basis, o.Approval, monthly, increment, func(ctx context.Context, cloud diskGrowthCloudAdmission) (diskGrowthCredential, error) {
		return c.issueDiskGrowthCredential(ctx, credentialJournal, owner.binding, cloud)
	})
	if err != nil {
		return result, err
	}
	progress("fresh cloud and guest checks, then one disk resize")
	resize, err := prepareDiskResizeJournal(o.Directory, o.Approval, target, c.clock().UTC(), until)
	if err != nil {
		return result, err
	}
	if _, _, err = resize.execute(ctx, c, owner.binding, gate); err != nil {
		if failure := gate.failure(); failure != nil {
			return result, failure
		}
		return result, err
	}
	progress("original resize operation and new cloud capacity")
	confirmed, err := resize.confirm(ctx, c, owner.binding)
	if err != nil {
		return result, err
	}
	progress("filesystem growth and independent host verification")
	// The filesystem step gets its own certificate after the confirmed resize
	// (owner decision 2026-12-06): the resize certificate's five minutes are
	// spent by then at live provider speed.
	at = c.clock().UTC()
	filesystemUntil := at.Add(diskGrowthCredentialStage)
	if o.Approval.ValidUntil().Before(filesystemUntil) {
		filesystemUntil = o.Approval.ValidUntil()
	}
	filesystemCredentialJournal, err := prepareDiskGrowthCredentialJournal(o.Directory, basis, o.Approval, "filesystem", at, filesystemUntil.Truncate(time.Second))
	if err != nil {
		return result, err
	}
	filesystemCredential, err := c.issueDiskGrowthFilesystemCredential(ctx, filesystemCredentialJournal, owner.binding, confirmed)
	if err != nil {
		return result, err
	}
	filesystem, err := prepareDiskGrowthFilesystemJournal(o.Directory, basis, o.Approval, confirmed, filesystemCredential, c.clock().UTC())
	if err != nil {
		return result, err
	}
	complete, err := c.executeDiskGrowthFilesystem(ctx, filesystem, owner.binding)
	if err != nil {
		return result, err
	}
	progress("verified completion and lock release")
	return c.finishDiskGrowth(ctx, o.Approval, storage.journal, owner.binding, owner.manager, complete)
}

// Finish consumes only a verified in-process completion and a live owner.
func (c *ReadClient) finishDiskGrowth(ctx context.Context, approval control.DeploymentApproval, journal *deploymentWriteJournalFiles, owner *control.DeploymentOwnership, manager *control.OwnershipManager, complete diskGrowthFilesystemCompletion) (result DeploymentDiskGrowthResult, err error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || journal == nil || owner == nil || manager == nil {
		return result, errDiskResize
	}
	for _, kind := range []string{"deployment-terminal-intent", "deployment-terminal-result", "deployment-terminal-uncertain"} {
		if _, err := os.Lstat(journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return result, errDiskResize
		}
	}
	result, err = complete.result(approval, c.clock().UTC())
	if err != nil {
		return result, err
	}
	if _, err = owner.Observe(ctx); err != nil {
		return result, err
	}
	// Observe may take time or discover loss of ownership. Recheck all source
	// and stage records after it, immediately before admitting release.
	result, err = complete.result(approval, c.clock().UTC())
	if err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, errDiskResize
	}
	outcomes, err := json.Marshal(result)
	if err != nil {
		return result, errDiskResize
	}
	if err = journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", approval.Scope().OperationID, backupHash(outcomes), c.clock().UTC()}); err != nil {
		return result, err
	}
	released, releaseErr := manager.Release(ctx)
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		return result, fmt.Errorf("%w: lock release uncertain", errDiskResize)
	}
	if err = journal.write("deployment-terminal-result", deploymentDiskGrowthCompletionRecord{"DeploymentDiskGrowthCompletionV1", approval.Scope().OperationID, released.SHA256, released.Descriptor, result, c.clock().UTC()}); err != nil {
		return result, err
	}
	result.Released = true
	return result, nil
}

func (v diskGrowthFilesystemCompletion) result(a control.DeploymentApproval, now time.Time) (DeploymentDiskGrowthResult, error) {
	j := v.journal
	if j == nil || !j.consumed || j.approval.Scope() != a.Scope() || !j.current(now) || now.Before(v.verifiedAt) || len(j.records["verified"].data) == 0 || v.receipt.Schema != "HostVolumeGrowthVerifiedV1" {
		return DeploymentDiskGrowthResult{}, errDiskResize
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil {
		return DeploymentDiskGrowthResult{}, errDiskResize
	}
	return DeploymentDiskGrowthResult{OperationID: r.OperationID, DiskID: r.DataDisk.ID, OldSizeGiB: r.OldSizeGiB, NewSizeGiB: r.NewSizeGiB, ResizeSHA256: backupHash(j.resize.journal.records["verified"].data), FilesystemSHA256: backupHash(j.records["verified"].data), Receipt: v.receipt}, nil
}
