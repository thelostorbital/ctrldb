// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/host"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ObserveHostFrame persists ordered public milestones from the authenticated
// stream. Neither initialized nor protection-ready means protected backups,
// quiescence, completion or permission to release the original environment lock.
// Protection results without a corresponding issued command are refused.
func (a *deploymentHostAdmission) ObserveHostFrame(ctx context.Context, frame hostoperation.ControllerFrame) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Failure evidence may arrive immediately before EOF revokes authority.
	// Persist only its bound enum; never use it to advance a milestone.
	if frame.Kind == "initialization-failed" {
		if ctx == nil || ctx.Err() != nil || !a.recorded || a.initialized || a.protectionReady || a.checkRecords() != nil {
			return a.fail()
		}
		report, err := hostoperation.ParseInitializationFailureReport(frame, a.claim)
		if err != nil {
			return a.fail()
		}
		if a.write("initialization-failed", report) != nil {
			return a.fail()
		}
		return a.fail()
	}
	// A host that reports a failed protection step closes its stream next;
	// an observation cancelled by that EOF has already marked this admission
	// lost. The report is still evidence: it is validated against the
	// dispatched permit, recorded, and never advances anything (live attempt
	// 151 lost a base-restore failure report this way).
	if frame.Kind == "protection-result" && a.lost && failedProtectionReport(frame.Document) {
		if a.recorded && a.claim != "" && ctx != nil && ctx.Err() == nil && len(frame.Signature) == 0 && len(frame.Document) <= 16<<10 && a.checkRecords() == nil {
			_ = a.recordProtectionResult(ctx, frame)
		}
		return a.fail()
	}
	if a.lost || !a.recorded || a.claim == "" || ctx == nil || ctx.Err() != nil || len(frame.Signature) != 0 || len(frame.Document) == 0 || len(frame.Document) > 16<<10 || !a.milestoneCurrent() || a.checkRecords() != nil {
		return a.fail()
	}
	// Freeze public evidence before decoding and writing; never persist unknown
	// payloads or arbitrary host diagnostics that could contain private material.
	frame.Document = bytes.Clone(frame.Document)
	switch frame.Kind {
	case "backup-observation":
		if a.protectionCompleted != len(hostoperation.ProtectionKinds()) || a.protection != nil {
			return a.fail()
		}
		desired, err := host.RenderProvisionedPBMStorage(a.input.Configuration())
		if err != nil {
			return a.fail()
		}
		next, err := a.backupState.Next(frame.Document, a.claim, a.backupReceipt, desired, a.replicaSet, a.expires, frame.ObservationTime(a.clock().UTC()))
		if err != nil {
			return a.fail()
		}
		if a.write(fmt.Sprintf("backup.observation.%04d", next.Sequence()), struct {
			Schema string
			Frame  hostoperation.ControllerFrame
		}{"DeploymentHostBackupObservationV1", frame}) != nil {
			return a.fail()
		}
		a.backupState = next
		if next.Failed() || ctx.Err() != nil || !a.milestoneCurrent() {
			return a.fail()
		}
		return nil
	case "protection-result":
		return a.recordProtectionResult(ctx, frame)
	case "activation-ready":
		return a.recordActivationReady(frame)
	case "activation-result":
		return a.recordActivationResult(frame)
	case "initialized":
		if a.initialized || a.protectionReady || !a.validInitializationReport(frame.Document) {
			return a.fail()
		}
	case "protection-ready":
		var report struct {
			Schema      string `json:"schema"`
			ClaimSHA256 string `json:"claimSHA256"`
		}
		if !a.initialized || a.protectionReady || json.Unmarshal(frame.Document, &report) != nil || report.Schema != "HostControllerProtectionReadyV1" || report.ClaimSHA256 != a.claim {
			return a.fail()
		}
		canonical, err := json.Marshal(report)
		if err != nil || !bytes.Equal(canonical, frame.Document) {
			return a.fail()
		}
	default:
		return a.fail()
	}
	record := struct {
		Schema string                        `json:"schema"`
		Frame  hostoperation.ControllerFrame `json:"frame"`
	}{"DeploymentHostMilestoneV1", frame}
	if a.write(frame.Kind, record) != nil || ctx.Err() != nil || !a.milestoneCurrent() {
		return a.fail()
	}
	if frame.Kind == "initialized" {
		a.initialized = true
		var report struct {
			Heartbeat hostoperation.PBMHeartbeatReceipt `json:"heartbeat"`
		}
		if json.Unmarshal(frame.Document, &report) != nil {
			return a.fail()
		}
		a.container = report.Heartbeat.ContainerID
	} else {
		a.protectionReady = true
	}
	return nil
}

// milestoneCurrent reads the clock only after the owner snapshot: an ownership
// observation that completes while this check waits for the owner records
// evidence observed after any earlier clock reading, which would look not yet
// valid and refuse a current milestone.
func (a *deploymentHostAdmission) milestoneCurrent() bool {
	a.owner.mu.Lock()
	lost, last := a.owner.lost, a.owner.last
	a.owner.mu.Unlock()
	now := a.clock().UTC()
	current := !lost && last.FreshAt(now)
	return current && !now.Before(a.issuedEvidence.ObservedAt()) && now.Before(a.until) && (a.refresh == nil || now.Before(a.refresh.proof.ValidUntil))
}
func (a *deploymentHostAdmission) validInitializationReport(document []byte) bool {
	var report struct {
		Schema                   string                            `json:"schema"`
		Heartbeat                hostoperation.PBMHeartbeatReceipt `json:"heartbeat"`
		BackupProtectionVerified bool                              `json:"backupProtectionVerified"`
		ClaimReleased            bool                              `json:"claimReleased"`
	}
	if json.Unmarshal(document, &report) != nil {
		return false
	}
	canonical, err := json.Marshal(report)
	if err != nil || !bytes.Equal(canonical, document) || report.Schema != "HostControllerInitializationV1" || report.BackupProtectionVerified || report.ClaimReleased {
		return false
	}
	heartbeat := report.Heartbeat
	if heartbeat.Schema != "HostPBMHeartbeatV1" || heartbeat.ClaimSHA256 != a.claim || !sha256Pattern.MatchString(heartbeat.ContainerID) {
		return false
	}
	var admission hostoperation.InitializationAdmission
	if json.Unmarshal(a.document, &admission) != nil {
		return false
	}
	id := hostmongo.Identity{ReplicaSet: admission.Request.ReplicaSet, MemberDNS: admission.Request.MemberDNS}
	return hostmongo.VerifyHeartbeatReport(heartbeat.First, heartbeat.Second, id, admission.ObservedAt, heartbeat.VerifiedAt, a.clock().UTC()) == nil
}

var _ hostoperation.OwnershipExchangeAuthority = (*deploymentHostAdmission)(nil)

// failedProtectionReport reports whether a protection result explicitly says
// the step failed. Validation against the dispatched permit happens later.
func failedProtectionReport(document []byte) bool {
	var report struct {
		Succeeded *bool `json:"succeeded"`
	}
	return len(document) > 0 && json.Unmarshal(document, &report) == nil && report.Succeeded != nil && !*report.Succeeded
}
