// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"io"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// DeploymentHostGate is the production provider boundary for one enrolled host
// session. Implementations must freshly verify approval, credentials, exact
// permissions, original VM custody, installed release and enrollment readback
// before answering, and must answer within an ownership window: long provider
// reads belong in separately bounded collection, never inside these calls.
type DeploymentHostGate interface {
	deploymentHostRevalidator
	deploymentHostProtectionGate
	deploymentHostActivationGate
}

// DeploymentHostSessionOptions binds one runner input, controller key and
// authenticated stream to the original continuous environment owner.
type DeploymentHostSessionOptions struct {
	Owner         *DeploymentOwnership
	RunnerInput   []byte
	ControllerKey crypto.Signer
	Directory     StateDirectory
	Gate          DeploymentHostGate
	Clock         func() time.Time
	Stream        io.ReadWriteCloser
	PITR          hostoperation.PITRByteVerifier
}

// DeploymentHostSessionProgress reports only durably recorded milestones. None
// of these values proves protected backups, quiescence or permission to
// release the original environment lock.
type DeploymentHostSessionProgress struct {
	// Provider diagnostics are fixed stages; no provider response text is retained.
	ProviderAdmissionFailure     string `json:",omitempty"`
	ProtectionObservationFailure string `json:",omitempty"`
	// These failure stages are fixed local diagnostics, never provider or peer text.
	OwnershipFailure   string `json:",omitempty"`
	ObservationFailure string `json:",omitempty"`
	AdmissionFailure   string `json:",omitempty"`
	IssueFailure       string `json:",omitempty"`
	// Which side ended a failed session first, and how the controller's
	// tunnel process exited. Fixed local values; observations, not failures.
	SessionEnd                         string `json:",omitempty"`
	TunnelExit                         string `json:",omitempty"`
	AdmissionDispatched, ClaimRecorded bool
	Initialized, ProtectionReady       bool
	PITRBytesRecorded, Activated       bool
	ProtectionCompleted                int
	BackupObservations                 uint64
}

// HasFailureDiagnostic lets history readers reject a claimed successful outcome
// that also records a failure. Absence of diagnostics is never proof of success.
func (p DeploymentHostSessionProgress) HasFailureDiagnostic() bool {
	return p.AdmissionFailure != "" || p.OwnershipFailure != "" || p.ObservationFailure != "" || p.IssueFailure != "" || p.ProviderAdmissionFailure != "" || p.ProtectionObservationFailure != ""
}

// RunDeploymentHostSession performs one admission exchange and maintains the
// original ownership over the stream until it ends. It never retries,
// reconnects, clears host claims or releases ownership; any return requires the
// caller to preserve every record and investigate before another attempt.
func RunDeploymentHostSession(ctx context.Context, o DeploymentHostSessionOptions) (DeploymentHostSessionProgress, error) {
	var progress DeploymentHostSessionProgress
	if o.Stream == nil {
		return progress, invalidBootstrapRecord("host session stream unavailable")
	}
	if ctx == nil || ctx.Err() != nil || o.Owner == nil || o.Gate == nil || o.Clock == nil {
		_ = o.Stream.Close()
		return progress, invalidBootstrapRecord("host session admission unavailable")
	}
	a, err := newDeploymentHostAdmission(o.Owner, o.RunnerInput, o.ControllerKey, o.Directory, o.Gate, o.Clock)
	if err != nil {
		_ = o.Stream.Close()
		return progress, err
	}
	input, err := hostoperation.ParseRunnerInput(o.RunnerInput, o.Clock().UTC())
	if err != nil {
		_ = o.Stream.Close()
		return progress, invalidBootstrapRecord("host session runner input")
	}
	public := ed25519.PublicKey(a.public)
	out, err := input.ExchangeAdmission(ctx, o.Stream, public, a)
	if err == nil {
		if o.PITR != nil {
			err = out.MaintainOwnershipWithPITRBytes(ctx, a, o.PITR)
		} else {
			err = out.MaintainOwnership(ctx, a)
		}
	}
	a.mu.Lock()
	progress = DeploymentHostSessionProgress{OwnershipFailure: hostoperation.OwnershipFailureStage(err), SessionEnd: hostoperation.OwnershipSessionEnd(err), ObservationFailure: a.observationFailure, IssueFailure: a.issueFailure, AdmissionFailure: a.admissionFailure, AdmissionDispatched: a.dispatched, ClaimRecorded: a.recorded, Initialized: a.initialized, ProtectionReady: a.protectionReady, ProtectionCompleted: a.protectionCompleted, BackupObservations: a.backupState.Sequence(), PITRBytesRecorded: a.backupBytesRecorded, Activated: a.activation.done}
	a.mu.Unlock()
	if err == nil && !progress.Activated {
		err = invalidBootstrapRecord("host session ended without verified activation; preserve records and investigate")
	}
	return progress, err
}

// RestoreHostGate is the provider authority of an isolated restore target's
// session: fresh admission revalidation and copied-storage/restore permits.
type RestoreHostGate interface {
	deploymentHostRevalidator
	deploymentHostProtectionGate
}

// RestoreHostSessionOptions bind one restore-target runner input, controller
// key and authenticated stream to the restore operation's owner.
type RestoreHostSessionOptions struct {
	Owner         *DeploymentOwnership
	RunnerInput   []byte
	ControllerKey crypto.Signer
	Directory     StateDirectory
	Gate          RestoreHostGate
	Clock         func() time.Time
	Stream        io.ReadWriteCloser
}

// RestoreHostSessionResult reports the durably recorded restore milestones
// and the verified receipts of the base and point-in-time restores.
type RestoreHostSessionResult struct {
	// These failure stages are fixed local diagnostics, never provider or peer text.
	OwnershipFailure                                string `json:",omitempty"`
	ObservationFailure                              string `json:",omitempty"`
	AdmissionFailure                                string `json:",omitempty"`
	IssueFailure                                    string `json:",omitempty"`
	AdmissionDispatched, ClaimRecorded, Initialized bool
	Completed                                       int
	Restores                                        []hostoperation.RestoreRehearsalReceipt
}

// HasFailureDiagnostic rejects contradictory successful restore history.
func (r RestoreHostSessionResult) HasFailureDiagnostic() bool {
	return r.AdmissionFailure != "" || r.OwnershipFailure != "" || r.ObservationFailure != "" || r.IssueFailure != ""
}

// RunRestoreHostSession performs the admission exchange of a restore target
// and maintains ownership until its final verified restore. Like the
// deployment session it never retries, reconnects or clears host claims.
func RunRestoreHostSession(ctx context.Context, o RestoreHostSessionOptions) (RestoreHostSessionResult, error) {
	var result RestoreHostSessionResult
	if o.Stream == nil {
		return result, invalidBootstrapRecord("restore session stream unavailable")
	}
	if ctx == nil || ctx.Err() != nil || o.Owner == nil || o.Gate == nil || o.Clock == nil {
		_ = o.Stream.Close()
		return result, invalidBootstrapRecord("restore session admission unavailable")
	}
	input, err := hostoperation.ParseRunnerInput(o.RunnerInput, o.Clock().UTC())
	if err != nil || !input.RestoreRehearsal() {
		_ = o.Stream.Close()
		return result, invalidBootstrapRecord("restore session runner input")
	}
	a, err := newDeploymentHostAdmission(o.Owner, o.RunnerInput, o.ControllerKey, o.Directory, o.Gate, o.Clock)
	if err != nil {
		_ = o.Stream.Close()
		return result, err
	}
	out, err := input.ExchangeAdmission(ctx, o.Stream, ed25519.PublicKey(a.public), a)
	if err == nil {
		err = out.MaintainOwnership(ctx, a)
	}
	a.mu.Lock()
	result = RestoreHostSessionResult{OwnershipFailure: hostoperation.OwnershipFailureStage(err), ObservationFailure: a.observationFailure, IssueFailure: a.issueFailure, AdmissionFailure: a.admissionFailure, AdmissionDispatched: a.dispatched, ClaimRecorded: a.recorded, Initialized: a.initialized, Completed: a.protectionCompleted, Restores: append([]hostoperation.RestoreRehearsalReceipt(nil), a.restoreReceipts...)}
	a.mu.Unlock()
	if err == nil && (result.Completed != len(hostoperation.RestoreKinds()) || len(result.Restores) != 2) {
		err = invalidBootstrapRecord("restore session ended without both verified restores; preserve records and investigate")
	}
	return result, err
}
