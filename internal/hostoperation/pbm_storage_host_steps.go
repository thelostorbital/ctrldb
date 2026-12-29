// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Owned by the original service and serialized by job.mu. No reconnect,
// replacement insert, rollback or recovery from a failed step is supported.
type pbmStorageStepState struct {
	authority pbmStorageAuthority
	database  *hostmongo.PBMStorageCreation
	chain     PBMStorageStepChain
	progress  hostmongo.PBMStorageCreationProgress
	evidence  []jobEvidence
	stopped   bool
}

func (s *StartedPBM) stopStorageSteps() (receipt PBMStorageStepReceipt) {
	if s == nil || s.authority == nil || s.authority.job == nil {
		return
	}
	s.authority.job.mu.Lock()
	defer s.authority.job.mu.Unlock()
	if state := s.authority.storageSteps; state != nil {
		state.stopped = true
		receipt.Progress, receipt.Storage = state.progress, state.authority.receipt
		_ = state.database.Close()
	}
	return receipt
}

func (a *pbmServiceAuthority) storageStepsIncomplete() bool {
	if a == nil {
		return false
	}
	if a.job == nil {
		return a.storageSteps != nil
	}
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	return a.storageSteps != nil && !a.storageSteps.chain.Complete()
}

// storageStepCeiling bounds one host storage step below its signed permit's
// expiry, which remains the authority. It must exceed the database step
// ceiling plus the custody checks around it; the earlier 40 s did not on a live
// host (attempt 110, 10 Dec 2026: steps took 28-33 s and readback overran).
const storageStepCeiling = 120 * time.Second

// StorageStep retains the same original host claim and database operation while
// obtaining new signed protection evidence for each bounded step.
func (s *InitializedHost) StorageStep(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedPBMStorageStepProtection) (PBMStorageStepReceipt, error) {
	if s == nil {
		return PBMStorageStepReceipt{}, errInitialization
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || permit == nil || s.closed || s.pbm == nil || s.recovery == nil || (s.escrowSteps != nil && !s.escrowComplete) {
		receipt := s.pbm.stopStorageSteps()
		receipt.FailureStage = "host-input"
		return receipt, errInitialization
	}
	ctx, cancel := context.WithDeadline(ctx, permit.permit.Protection.ValidUntil)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, storageStepCeiling)
	defer stop()
	if s.recovery.Verify(ctx, walltime.Now()) != nil {
		receipt := s.pbm.stopStorageSteps()
		receipt.FailureStage = "host-recovery"
		return receipt, errInitialization
	}
	return s.pbm.ConfigureStorageStep(ctx, desired, permit)
}

// ConfigureStorageStep preserves all original native checks and the one insert.
// Any failure after admission is terminal, including a repeated or malformed
// next command. A partial receipt is investigation evidence only.
func (s *StartedPBM) ConfigureStorageStep(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedPBMStorageStepProtection) (receipt PBMStorageStepReceipt, resultErr error) {
	stage := "storage-input"
	defer func() {
		if resultErr != nil {
			receipt.FailureStage = stage
		}
	}()
	if s == nil || s.authority == nil || s.authority.job == nil {
		return receipt, errEngineInstall
	}
	a := s.authority
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	state := a.storageSteps
	if state != nil {
		receipt.Progress, receipt.Storage = state.progress, state.authority.receipt
		if state.stopped {
			return receipt, errEngineInstall
		}
		state.stopped = true
	}
	defer func() {
		if resultErr != nil && state != nil {
			if state.authority.failureStage != "" {
				stage = state.authority.failureStage
			}
			state.stopped = true
			receipt.Complete, receipt.CompletedAt = false, time.Time{}
			receipt.Progress, receipt.Storage = state.progress, state.authority.receipt
			_ = state.database.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || permit == nil || s.inputs == nil || s.inputs.inputs == nil || s.inputs.inputs.claim == nil || a.running == nil || (state == nil && a.storageAttempted) {
		return receipt, errEngineInstall
	}
	c := s.inputs.inputs.claim
	r := c.record.Request
	request := PBMStorageProtectionRequest{c.Digest(), a.running.Creation.ContainerID, r.Project, r.Zone, r.InstanceID, r.ManifestSHA256, desired.SHA256(), r.ExpiresAt}
	if state == nil {
		state = &pbmStorageStepState{authority: pbmStorageAuthority{service: s, desired: desired}, stopped: true}
	}
	stage = "storage-admission"
	if len(a.heartbeatEvidence.data) == 0 || state.chain.ValidateNextPermit(permit, desired, request, r.PBMControllerKeySHA256, walltime.Now()) != nil {
		return receipt, errEngineInstall
	}
	a.storageAttempted, a.storageSteps = true, state
	ctx, cancel := context.WithDeadline(ctx, permit.permit.Protection.ValidUntil)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, storageStepCeiling)
	defer stop()
	j := &state.authority
	// Refresh only at an authenticated transition. All earlier evidence files
	// stay immutable and remain part of every subsequent custody check.
	j.protection = &SignedPBMStorageProtection{permit: permit.permit.Protection, controllerKeySHA256: permit.keySHA256, evidence: permit.evidence}
	j.protectionDigest = ""
	receipt = PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: permit.permit.Step, ClaimSHA256: request.ClaimSHA256, ContainerID: request.ContainerID, ConfigurationSHA256: request.ConfigurationSHA256, PermitSHA256: permit.digest, PreviousReceiptSHA256: state.chain.PreviousReceiptSHA256(), StartedAt: walltime.Now()}
	stage = "storage-journal"
	if receipt.Step == "admit" {
		if j.check(ctx) != nil || state.admit(ctx, permit) != nil {
			return receipt, errEngineInstall
		}
	} else {
		if state.write(ctx, "pbm.storage.step."+receipt.Step+".protection.json", json.RawMessage(permit.evidence)) != nil {
			return receipt, errEngineInstall
		}
		switch receipt.Step {
		case "intent":
			stage = "storage-ca"
			c.mu.Lock()
			ca, err := readPBMCA(c.root)
			sum := sha256.Sum256(ca)
			if err == nil && hex.EncodeToString(sum[:]) != r.CASHA256 {
				err = errPBMInputs
			}
			c.mu.Unlock()
			if err == nil {
				state.database, err = hostmongo.BeginPBMStorageCreation(ctx, hostmongo.Identity{ReplicaSet: r.ReplicaSet, MemberDNS: r.MemberDNS}, ca, s.inputs.password, desired, j)
			}
			clear(ca)
			if err != nil {
				return receipt, errEngineInstall
			}
			state.progress, err = state.database.Advance(ctx, "prepare")
			if err != nil {
				stage = hostmongo.PBMStorageFailureStage(err)
				return receipt, errEngineInstall
			}
		case "insert", "readback", "verify", "record":
			var err error
			state.progress, err = state.database.Advance(ctx, receipt.Step)
			if err != nil {
				stage = hostmongo.PBMStorageFailureStage(err)
				return receipt, errEngineInstall
			}
		case "seal":
			stage = "storage-completion"
			if _, err := j.finish(ctx, state.progress.Observed, nil); err != nil {
				return receipt, errEngineInstall
			}
			if state.database.Close() != nil {
				stage = "database-disconnect"
				return receipt, errEngineInstall
			}
		default:
			return receipt, errEngineInstall
		}
	}
	stage = "storage-completion"
	if ctx.Err() != nil {
		return receipt, errEngineInstall
	}
	receipt.Progress, receipt.Storage = state.progress, j.receipt
	receipt.Complete, receipt.CompletedAt = true, walltime.Now()
	raw, err := json.Marshal(receipt)
	if err != nil {
		return receipt, errEngineInstall
	}
	next, err := state.chain.AcceptReceipt(permit, raw, desired, request, r.PBMControllerKeySHA256, walltime.Now())
	if err != nil || state.write(ctx, "pbm.storage.step."+receipt.Step+".result.json", receipt) != nil || ctx.Err() != nil || !validStorageStepPermit(permit.permit, walltime.Now()) {
		return receipt, errEngineInstall
	}
	state.chain, state.stopped = next, receipt.Step == "seal"
	return receipt, nil
}

func (s *pbmStorageStepState) write(ctx context.Context, name string, value any) error {
	a := s.authority.service.authority
	return a.withCurrent(ctx, func(c *Claim) error {
		if a.verifyRecordsLocked() != nil {
			return errEngineInstall
		}
		e, err := pbmWrite(c, name, value)
		if err == nil {
			s.evidence = append(s.evidence, e)
		}
		return err
	})
}

func (s *pbmStorageStepState) admit(ctx context.Context, permit *SignedPBMStorageStepProtection) error {
	a, j := s.authority.service.authority, &s.authority
	return a.withCurrent(ctx, func(c *Claim) error {
		if a.verifyRecordsLocked() != nil {
			return errEngineInstall
		}
		var err error
		a.storageProtection, err = pbmWrite(c, "pbm.storage.protection.json", json.RawMessage(permit.evidence))
		if err != nil {
			return err
		}
		a.storageAdmission, err = pbmWrite(c, "pbm.storage.admission.json", struct {
			Schema              string `json:"schema"`
			ClaimSHA256         string `json:"claimSHA256"`
			ContainerID         string `json:"containerId"`
			ConfigurationSHA256 string `json:"configurationSHA256"`
			ProtectionSHA256    string `json:"protectionSHA256"`
			PermitSHA256        string `json:"permitSHA256"`
		}{"HostPBMStorageStepAdmissionV1", c.Digest(), a.running.Creation.ContainerID, j.desired.SHA256(), j.protectionDigest, permit.digest})
		return err
	})
}
