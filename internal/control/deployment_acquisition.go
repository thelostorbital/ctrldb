// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// This read-only port must independently bind current credentials, exact
// control-object write permission, original bucket custody, complete deployment
// prerequisites and cleanup readiness to the approved plan. A saved approval
// or a self-hashed receipt alone cannot satisfy it. The receipt is forensic;
// the returned deadline bounds admission and must include every evidence expiry.
type DeploymentOwnershipRevalidator interface {
	RevalidateDeploymentOwnership(context.Context, DeploymentApproval) ([]byte, time.Time, error)
}

type DeploymentAcquisitionOptions struct {
	Context     context.Context
	Approval    DeploymentApproval
	Holder      BootstrapHolderV1
	Directory   StateDirectory
	Store       EnvironmentLockStore
	Revalidator DeploymentOwnershipRevalidator
	CLIVersion  string
	// Use the provider clock for all admission and ownership deadlines.
	// Nil selects the wall clock. It never extends reviewed deadlines.
	Clock func() time.Time
}

// AcquireApprovedDeploymentOwnership records exact consent and fresh admission
// evidence before the existing generation-conditioned acquisition protocol.
// It never adopts a saved actor, releases an ambiguous lock, or resumes work.
// No CLI apply path is enabled by exposing this controller/provider boundary.
func AcquireApprovedDeploymentOwnership(o DeploymentAcquisitionOptions) (*OwnershipManager, error) {
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	return acquireApprovedDeploymentOwnership(o, clock, nil)
}
func acquireApprovedDeploymentOwnership(o DeploymentAcquisitionOptions, clock func() time.Time, ticker OwnershipTicker) (*OwnershipManager, error) {
	stage := "options"
	fail := func() (*OwnershipManager, error) {
		return nil, invalidBootstrapRecord("deployment approval admission " + stage + "; preserve evidence and investigate")
	}
	if clock == nil || o.Context == nil || o.Context.Err() != nil || o.Store == nil || o.Revalidator == nil || !validHolder(o.Holder) || o.Holder.Impersonated != "" || o.CLIVersion == "" {
		return fail()
	}
	at := clock().UTC()
	if !o.Approval.ValidAt(at) || o.Holder.Account != o.Approval.record.Account {
		return fail()
	}
	if !planIDPattern.MatchString(o.Approval.record.PlanID) {
		return nil, invalidBootstrapRecord("legacy post-release approval cannot acquire ownership; create and approve a fresh review; preserve original records")
	}
	// Detach all approval bytes before invoking a provider port.
	approval, err := ParseDeploymentApproval(o.Approval.JSON())
	if err != nil {
		return fail()
	}
	if _, err := NewStateDirectory(o.Directory.path); err != nil {
		return fail()
	}
	identity, err := os.Lstat(o.Directory.path)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(o.Context, approval.ValidUntil().Sub(at))
	defer cancel()
	stage = "provider revalidation"
	receipt, until, err := o.Revalidator.RevalidateDeploymentOwnership(ctx, approval)
	receipt = bytes.Clone(receipt)
	now := clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(at) || !approval.ValidAt(now) || !now.Before(until) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) {
		return fail()
	}
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	stage = "durable admission"
	approvalPath := filepath.Join(o.Directory.path, "deployment-approval-"+approval.record.OperationID+".json")
	if writePrivateFileExclusive(approvalPath, approval.JSON()) != nil {
		return fail()
	}
	admission, err := json.Marshal(struct {
		Schema                 string
		Scope                  DeploymentOwnershipScope
		Evidence               []byte
		ObservedAt, ValidUntil time.Time
	}{"DeploymentAcquisitionAdmissionV1", approval.Scope(), receipt, at, until})
	admissionPath := filepath.Join(o.Directory.path, "deployment-admission-"+approval.record.OperationID+".json")
	if err != nil || writePrivateFileExclusive(admissionPath, admission) != nil {
		return fail()
	}
	approvalInfo, err := os.Lstat(approvalPath)
	if err != nil {
		return fail()
	}
	admissionInfo, err := os.Lstat(admissionPath)
	if err != nil {
		return fail()
	}
	unchanged := func() bool {
		current, err := os.Lstat(o.Directory.path)
		if err != nil || !os.SameFile(identity, current) {
			return false
		}
		for _, v := range []struct {
			path string
			data []byte
			info os.FileInfo
		}{{approvalPath, approval.JSON(), approvalInfo}, {admissionPath, admission, admissionInfo}} {
			info, err := os.Lstat(v.path)
			if err != nil || !os.SameFile(info, v.info) {
				return false
			}
			raw, err := readPrivateFile(v.path, MaxEnvelopeBytes)
			if err != nil || !bytes.Equal(raw, v.data) {
				return false
			}
		}
		return true
	}
	stage = "persisted admission verification"
	started := clock().UTC()
	if ctx.Err() != nil || started.Before(now) || !approval.ValidAt(started) || !started.Before(until) || !unchanged() {
		return fail()
	}
	r := approval.record
	// V2 retains its wire shape. For the production workflow PlanV1Hash pins
	// the complete plan bytes and ContractHash pins the reviewed step sequence.
	// The seed acquisition ID satisfies the wire validator; the acquisition
	// protocol replaces it with fresh randomness before recording or dispatch.
	record := LockRecordV2{Schema: LockRecordSchemaV2, Project: r.Project, Environment: r.Environment, State: LockStateHeld, WorkflowID: r.WorkflowID, OperationID: r.OperationID, PlanID: r.PlanID, PlanV1Hash: r.PlanBytesSHA256, PlanDocumentSHA256: r.PlanDocumentSHA256, ContractHash: r.StepsSHA256, EnvelopeSHA256: r.ApprovalSHA256, EnvelopeBindingSHA256: r.ApprovalSHA256, AcquisitionID: strings.Repeat("1", 32), Holder: &o.Holder, AcquiredAt: timePointer(started), HeartbeatAt: timePointer(started), LeaseUntil: timePointer(started.Add(EnvironmentLockLease)), AuthorizationValidUntil: timePointer(approval.ValidUntil()), ExcludesHostAutomations: true, Readers: []string{}, Client: &LockClientV1{Schema: LockClientSchemaV1, HeartbeatSequence: 1}, CLIVersion: o.CLIVersion}
	record, _, err = SealLockRecordV2(record)
	if err != nil {
		return fail()
	}
	stage = "lock acquisition"
	manager, err := acquireDeploymentOwnership(deploymentOwnershipOptions{Context: o.Context, Directory: o.Directory, Record: record, Store: o.Store, Clock: clock, Ticker: ticker, AdmissionValidUntil: until})
	if err != nil {
		return nil, err // Acquisition already sanitizes errors and retains uncertain responses.
	}
	stage = "acquisition verification"
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !approval.ValidAt(finished) || !finished.Before(until) || !unchanged() {
		// Stop local renewal only. Preserve remote ownership on any ambiguity.
		_ = manager.Stop(context.Background())
		return fail()
	}
	return manager, nil
}
