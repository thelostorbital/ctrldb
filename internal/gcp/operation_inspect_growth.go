// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// These checks describe historical local consistency. They neither rebuild a
// process-local growth capability nor establish current provider quiescence.
func inspectDiskGrowthOutcome(records map[string][]byte, a control.DeploymentApproval, result DeploymentDiskGrowthResult, closed time.Time) bool {
	r, err := a.ReviewedDiskGrowth()
	if err != nil || result.Released || result.OperationID != r.OperationID || result.DiskID != r.DataDisk.ID || result.OldSizeGiB != r.OldSizeGiB || result.NewSizeGiB != r.NewSizeGiB || !a.ValidAt(closed) {
		return false
	}
	prefix := "deployment-disk-growth-" + r.OperationID
	read := func(suffix string, target any) bool {
		return decodeVersionJSON(records[prefix+suffix+".json"], target) == nil
	}
	hash := func(suffix string) string { return backupHash(records[prefix+suffix+".json"]) }
	var resize struct {
		Schema                 string
		Approval               json.RawMessage
		Target                 sdkDiskResizeTarget
		IntendedAt, ValidUntil time.Time
	}
	var response struct {
		Schema                           string
		Response                         []byte
		TransportSucceeded, ContextEnded bool
		DispatchedAt, ReceivedAt         time.Time
	}
	var capacity struct {
		Schema                              string
		Operation                           json.RawMessage
		CapacityVerified                    bool
		Host                                HostDiskTarget
		Boot, Data                          HostDiskCapacity
		ObservedAt, CompletedAt, ValidUntil time.Time
	}
	var resized struct {
		Schema, OutcomeSHA256  string
		VerifiedAt, ValidUntil time.Time
	}
	if !read("-resize.intent", &resize) || resize.Schema != "DiskResizeIntentV1" || !bytes.Equal(resize.Approval, a.JSON()) || !a.ValidAt(resize.IntendedAt) || !resize.IntendedAt.Before(resize.ValidUntil) || resize.ValidUntil.After(a.ValidUntil()) ||
		!read("-resize.response", &response) || response.Schema != "DiskResizeResponseV1" || !response.TransportSucceeded || response.ContextEnded || response.DispatchedAt.Before(resize.IntendedAt) || !response.ReceivedAt.Before(resize.ValidUntil) ||
		!read("-resize.outcome", &capacity) || capacity.Schema != "DiskGrowthResizeOutcomeV1" || !capacity.CapacityVerified || capacity.ObservedAt.Before(response.ReceivedAt) || capacity.CompletedAt.Before(capacity.ObservedAt) || !capacity.CompletedAt.Before(capacity.ValidUntil) || capacity.ValidUntil.After(resize.ValidUntil) ||
		!read("-resize.verified", &resized) || resized.Schema != "DiskGrowthResizeVerifiedV1" || resized.OutcomeSHA256 != hash("-resize.outcome") || resized.VerifiedAt.Before(capacity.CompletedAt) || !resized.VerifiedAt.Before(resized.ValidUntil) || resized.ValidUntil != capacity.ValidUntil || result.ResizeSHA256 != hash("-resize.verified") {
		return false
	}
	target := resize.Target
	wantHost := HostDiskTarget{Account: r.Account, Project: r.Project, Zone: r.Zone, Instance: ComputeIdentity(r.Instance), Boot: HostDiskIdentity{ComputeIdentity: ComputeIdentity(r.BootDisk), Device: r.BootDisk.Name}, Data: HostDiskIdentity{ComputeIdentity: ComputeIdentity(r.DataDisk), Device: r.DeviceName}}
	if target.Account != r.Account || target.Project != r.Project || target.Zone != r.Zone || target.DiskID != r.DataDisk.ID || target.DiskName != r.DataDisk.Name || target.OldSizeGiB != r.OldSizeGiB || target.NewSizeGiB != r.NewSizeGiB || capacity.Host != wantHost || capacity.Boot != (HostDiskCapacity{r.BootSizeGiB, r.BootType}) || capacity.Data != (HostDiskCapacity{r.NewSizeGiB, r.DataType}) {
		return false
	}
	original, err := parseDiskResizeSubmission(response.Response, target, response.DispatchedAt, response.ReceivedAt)
	if err != nil {
		return false
	}
	completed, err := parseDiskResizeSubmission(capacity.Operation, target, response.DispatchedAt, capacity.CompletedAt)
	var first, last diskSubmissionWire
	if err != nil || completed.operationID != original.operationID || completed.operationName != original.operationName || json.Unmarshal(response.Response, &first) != nil || json.Unmarshal(capacity.Operation, &last) != nil || last.Status != "DONE" || !last.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !last.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !last.EndTime.Equal(first.EndTime)) {
		return false
	}
	var intent struct {
		Schema, ApprovalSHA256, SourceSHA256, ResizeSHA256, ExecutionAdmissionSHA256 string
		Request                                                                      hosttransport.VolumeGrowthRequest
		StartedAt, ValidUntil                                                        time.Time
	}
	var dispatch hosttransport.VolumeGrowthReview
	var grown hosttransport.VolumeGrowthReceipt
	var outcome struct {
		Schema     string
		Outcome    hosttransport.VolumeGrowthOutcome
		Succeeded  bool
		RecordedAt time.Time
	}
	var readback struct {
		Schema     string
		Receipt    hosttransport.VolumeGrowthReceipt
		Succeeded  bool
		RecordedAt time.Time
	}
	var verified struct {
		Schema, ReadbackSHA256 string
		VerifiedAt             time.Time
	}
	// The filesystem step runs on its own certificate, issued after the
	// verified resize (owner decision 2026-12-06), and ends with it.
	var certificate struct {
		Schema, ResultSHA256    string
		CompletedAt, ValidUntil time.Time
	}
	if !read("-filesystem-credential.ready", &certificate) || certificate.Schema != "DiskGrowthCredentialReadyV1" || certificate.CompletedAt.Before(resized.VerifiedAt) ||
		!read("-filesystem.intent", &intent) || intent.Schema != "DiskGrowthFilesystemIntentV1" || intent.ApprovalSHA256 != a.Scope().EnvelopeSHA256 || intent.ResizeSHA256 != result.ResizeSHA256 || !storageSHA256Pattern.MatchString(intent.SourceSHA256) || !storageSHA256Pattern.MatchString(intent.ExecutionAdmissionSHA256) || intent.StartedAt.Before(certificate.CompletedAt) || !intent.StartedAt.Before(intent.ValidUntil) || intent.ValidUntil.After(certificate.ValidUntil) || intent.ValidUntil.After(a.ValidUntil()) ||
		!read("-filesystem.dispatch", &dispatch) || dispatch.Request != intent.Request || !storageSHA256Pattern.MatchString(dispatch.ProgramSHA256) ||
		!read("-filesystem.receipt", &grown) ||
		!read("-filesystem.outcome", &outcome) || outcome.Schema != "DiskGrowthFilesystemOutcomeV1" || !outcome.Succeeded || !outcome.Outcome.DispatchAttempted || outcome.Outcome.Receipt == nil || *outcome.Outcome.Receipt != grown || outcome.RecordedAt.Before(intent.StartedAt) ||
		!read("-filesystem.readback", &readback) || readback.Schema != "DiskGrowthFilesystemReadbackV1" || !readback.Succeeded || readback.Receipt != result.Receipt || readback.RecordedAt.Before(outcome.RecordedAt) ||
		!read("-filesystem.verified", &verified) || verified.Schema != "DiskGrowthFilesystemVerifiedV1" || verified.ReadbackSHA256 != hash("-filesystem.readback") || verified.VerifiedAt.Before(readback.RecordedAt) || !verified.VerifiedAt.Before(intent.ValidUntil) || verified.VerifiedAt.After(closed) || result.FilesystemSHA256 != hash("-filesystem.verified") {
		return false
	}
	request, volume := intent.Request, intent.Request.OriginalRequest
	return request.OperationID == r.OperationID && request.OldSizeBytes == r.OldSizeGiB<<30 && request.NewSizeBytes == r.NewSizeGiB<<30 && !request.ExpiresAt.Before(intent.ValidUntil) && !request.ExpiresAt.After(a.ValidUntil()) &&
		volume.OperationID == r.ApplyOperationID && volume.Project == r.Project && volume.Zone == r.Zone && volume.InstanceID == r.Instance.ID && volume.DiskID == r.DataDisk.ID && volume.DeviceName == r.DeviceName && volume.SizeBytes == r.OldSizeGiB<<30 && volume.Stack == r.Stack && volume.MountPoint == r.MountPoint && volume.FilesystemUUID == r.FilesystemUUID &&
		hosttransport.ValidHistoricalVolumeGrowth(request, grown, result.Receipt)
}
