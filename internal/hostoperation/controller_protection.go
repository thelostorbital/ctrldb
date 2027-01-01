// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

func (c *ControllerChannel) queueProtection(frame ControllerFrame) bool {
	c.operationMu.Lock()
	defer c.operationMu.Unlock()
	allowed := frame.Kind == "escrow" || frame.Kind == "storage" || frame.Kind == "access" || frame.Kind == "backup" || (frame.Kind == "activate" && c.activationProposed)
	if c.recoveryMode && restoreRecordKeys[frame.Kind] != "" && strings.HasPrefix(frame.Kind, "recover-") {
		allowed = true
	}
	if c.restoreMode {
		allowed = frame.Kind == "storage" || frame.Kind == "restore-base" || frame.Kind == "restore-pitr"
	}
	if !c.protectionReady || !allowed {
		return false
	}
	select {
	case c.commands <- frame:
		return true
	default:
		return false
	}
}

// ServeProtection keeps the ORIGINAL initialized host and claim alive for
// separately signed escrow/storage/access/backup commands. Ownership refreshes continue on
// the reader goroutine while one operation runs. Configuration is derived from
// the exact approved manifest, never supplied by a command frame. This phase
// does not certify final protection, quiescence, or terminal operation success.
//
// With recovery it also serves the three recovery commands, and refuses access
// and backup until the lost environment's data is restored and its accounts
// are taken over.
func (c *ControllerChannel) ServeProtection(state *InitializedHost, configuration config.ProvisioningConfiguration, recovery bool) error {
	if c == nil || c.claim == nil || state == nil || state.claim != c.claim || c.ctx == nil || c.ctx.Err() != nil || configuration.Revision() == "" || configuration.Revision() != c.claim.record.Request.ManifestSHA256 {
		return errControllerChannel
	}
	escrow, err := host.RenderProvisionedEscrow(configuration)
	if err != nil {
		return errControllerChannel
	}
	storage, err := host.RenderProvisionedPBMStorage(configuration)
	if err != nil {
		return errControllerChannel
	}
	access, err := host.RenderProvisionedAccess(configuration)
	if err != nil {
		return errControllerChannel
	}
	c.claim.mu.Lock()
	var key []byte
	if c.claim.controller != nil {
		key = append([]byte(nil), c.claim.controller.key...)
	}
	c.claim.mu.Unlock()
	sum := sha256.Sum256(key)
	keyHash := hex.EncodeToString(sum[:])
	if len(key) != ed25519.PublicKeySize || c.claim.record.Request.EscrowControllerKeySHA256 != keyHash || c.claim.record.Request.PBMControllerKeySHA256 != keyHash {
		return errControllerChannel
	}
	c.operationMu.Lock()
	if c.protectionStarted {
		c.operationMu.Unlock()
		return errControllerChannel
	}
	c.protectionStarted, c.recoveryMode = true, recovery
	c.operationMu.Unlock()
	defer c.loseAuthority()
	if c.ReportInitialization(state) != nil {
		return errControllerChannel
	}
	c.operationMu.Lock()
	c.commands = make(chan ControllerFrame, 1)
	c.protectionReady = true
	c.operationMu.Unlock()
	defer func() { c.operationMu.Lock(); c.protectionReady = false; c.operationMu.Unlock() }()
	if c.send("protection-ready", struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
	}{"HostControllerProtectionReadyV1", c.claim.Digest()}) != nil {
		return errControllerChannel
	}
	for {
		select {
		case <-c.ctx.Done():
			return errControllerChannel
		case frame := <-c.commands:
			if frame.Kind == "activate" {
				// Exactly one signed grant is accepted; failure keeps the claim.
				result, err := state.Activate(c.ctx, key, frame.Document, frame.Signature)
				if err != nil {
					c.ended("activation-failed")
				}
				if c.send("activation-result", struct {
					Schema    string           `json:"schema"`
					Receipt   ActivationResult `json:"receipt"`
					Succeeded bool             `json:"succeeded"`
				}{"HostControllerActivationResultV1", result, err == nil}) != nil || err != nil {
					return errControllerChannel
				}
				// Keep the stream until the controller has processed the result
				// and closes it, or the last ownership window lapses: an
				// immediate disconnect could cancel that processing.
				<-c.ctx.Done()
				return nil
			}
			receipt, err := dispatchProtection(c, state, key, escrow, storage, access, frame)
			if err != nil {
				reason := protectionEndReason(frame.Kind)
				// The receipt may never reach the controller; the host log
				// keeps its fixed step name (live attempt 116).
				if r, ok := receipt.(AccessReceipt); ok && accessFailedStage.MatchString(r.FailedStage) {
					reason += " at " + r.FailedStage
				}
				if stage := BackupFailedStage(err); accessFailedStage.MatchString(stage) {
					reason += " at " + stage
					if timing := BackupFailedTiming(err); phaseTimingPattern.MatchString(timing) {
						reason += " (" + timing + ")"
					}
				}
				c.ended(reason)
			}
			report := struct {
				Schema    string `json:"schema"`
				Kind      string `json:"kind"`
				Receipt   any    `json:"receipt"`
				Succeeded bool   `json:"succeeded"`
				Terminal  bool   `json:"terminal"`
			}{"HostControllerProtectionResultV1", frame.Kind, receipt, err == nil, false}
			// Partial receipts contain only identities/hashes, never secret payloads.
			if c.send("protection-result", report) != nil || err != nil {
				return errControllerChannel
			}
			if frame.Kind == "backup" {
				dispatched, ok := receipt.(hostmongo.BackupDispatchReceipt)
				if !ok || c.monitorBackup(state, storage, dispatched) != nil {
					return errControllerChannel
				}
				ready, err := state.activationReady()
				if err != nil {
					return errControllerChannel
				}
				c.operationMu.Lock()
				c.activationProposed = true
				c.operationMu.Unlock()
				if c.send("activation-ready", ready) != nil {
					return errControllerChannel
				}
			}
		}
	}
}

// protectionEndReason names a failed host step from the fixed command kinds;
// a frame's kind is peer input and never reaches the log otherwise.
func protectionEndReason(kind string) string {
	switch kind {
	case "escrow", "storage", "recover-catalog", "recover-data", "recover-accounts", "access", "backup":
		return kind + "-step-failed"
	}
	return "unknown-step-failed"
}

func dispatchProtection(c *ControllerChannel, state *InitializedHost, key []byte, escrow host.EscrowConfiguration, storage host.PBMStorageConfiguration, access host.AccessConfiguration, frame ControllerFrame) (any, error) {
	if c == nil || c.ctx == nil || c.ctx.Err() != nil || c.claim == nil || state == nil || state.claim != c.claim {
		return nil, errControllerChannel
	}
	if c.recoveryMode && (frame.Kind == "access" || frame.Kind == "backup") && !state.recovered() {
		return nil, errControllerChannel
	}
	switch frame.Kind {
	case "recover-catalog", "recover-data", "recover-accounts":
		permit, err := VerifyRestoreRehearsalPermit(key, frame.Document, frame.Signature, walltime.Now())
		if err != nil || !c.recoveryMode || permit.permit.Kind != frame.Kind {
			return nil, errControllerChannel
		}
		return state.RecoverStep(c.ctx, storage, permit)
	case "escrow":
		permit, err := VerifyEscrowStepPermit(key, frame.Document, frame.Signature, walltime.Now())
		if err != nil {
			return nil, err
		}
		return state.EscrowStep(c.ctx, escrow, permit)
	case "storage":
		permit, err := VerifyPBMStorageStepPermit(key, frame.Document, frame.Signature, walltime.Now())
		if err != nil {
			return nil, err
		}
		return state.StorageStep(c.ctx, storage, permit)
	case "access":
		permit, err := VerifyAccessPermit(key, frame.Document, frame.Signature, walltime.Now())
		if err != nil {
			return nil, err
		}
		return state.GrantAccess(c.ctx, access, permit)
	case "backup":
		permit, err := VerifyPBMBackupPermit(key, frame.Document, frame.Signature, walltime.Now())
		if err != nil {
			return nil, backupStageError{stage: "permit-verify"}
		}
		return state.DispatchBackup(c.ctx, storage, permit)
	default:
		return nil, errControllerChannel
	}
}
