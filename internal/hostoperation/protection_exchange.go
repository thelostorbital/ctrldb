// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ControllerProtectionAuthority extends the ownership authority with separately
// approved escrow/storage/backup issuance. BeforeProtection must revalidate current
// protection/permissions/approval and persist exact intent. ObserveHostFrame
// must validate and persist exact result receipts, including partial failures.
// Callbacks never write the stream. No result authorizes retry or lock release.
type ControllerProtectionAuthority interface {
	OwnershipExchangeAuthority
	IssueProtection(context.Context, string) ([]byte, []byte, error)
	BeforeProtection(context.Context, string, []byte, []byte) error
}

// protectionKinds is the only issuance order. Access follows storage so the
// new users exist before the first backup; backup leads to activation.
var protectionKinds = []string{"escrow", "storage", "access", "backup"}

// ProtectionKinds returns the fixed issuance order shared with the controller.
func ProtectionKinds() []string { return append([]string(nil), protectionKinds...) }

// ErrProtectionPending means the controller has not yet collected fresh
// protection evidence. Nothing is signed, recorded or sent; the next ownership
// refresh asks again. Every other issuance error still ends the session.
var ErrProtectionPending = errors.New("protection evidence pending")

type initializationEvent struct {
	Schema                   string              `json:"schema"`
	Heartbeat                PBMHeartbeatReceipt `json:"heartbeat"`
	BackupProtectionVerified bool                `json:"backupProtectionVerified"`
	ClaimReleased            bool                `json:"claimReleased"`
}
type protectionResultEvent struct {
	Schema    string          `json:"schema"`
	Kind      string          `json:"kind"`
	Receipt   json.RawMessage `json:"receipt"`
	Succeeded bool            `json:"succeeded"`
	Terminal  bool            `json:"terminal"`
}

// Called only by the single protocol writer, after the current ownership proof
// is acknowledged. A host operation may remain in flight across many refreshes.
func (c *controllerContinuity) dispatchNextProtection(parent context.Context, authority OwnershipExchangeAuthority, until time.Time) (err error) {
	stage := "protection-state"
	defer func() {
		if err != nil {
			err = protectionDispatchFailure{stage}
		}
	}()
	a, ok := authority.(ControllerProtectionAuthority)
	kinds := c.kinds()
	if !ok || !c.protectionReady || c.protectionPending != "" || c.protectionCompleted == len(kinds) {
		return nil
	}
	if c.protectionCompleted < 0 || c.protectionCompleted > len(kinds) {
		return errControllerChannel
	}
	kind := kinds[c.protectionCompleted]
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() != nil {
			stage = ownershipCancellationStage(ctx, stage)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	stage = "protection-issue"
	document, signature, err := a.IssueProtection(ctx, kind)
	if errors.Is(err, ErrProtectionPending) && len(document) == 0 && len(signature) == 0 && ctx.Err() == nil {
		return nil
	}
	if err != nil || ctx.Err() != nil || len(document) > 4096 || len(signature) != 64 {
		return errControllerChannel
	}
	document, signature = bytes.Clone(document), bytes.Clone(signature)
	stage = "protection-command"
	if c.verifyProtectionCommand(kind, document, signature, walltime.Now()) != nil {
		return errControllerChannel
	}
	stage = "protection-intent"
	if a.BeforeProtection(ctx, kind, bytes.Clone(document), bytes.Clone(signature)) != nil || ctx.Err() != nil {
		return errControllerChannel
	}
	stage = "protection-dispatch-command"
	if c.verifyProtectionCommand(kind, document, signature, walltime.Now()) != nil {
		return errControllerChannel
	}
	stage = "protection-permit"
	switch kind {
	case "escrow":
		c.protectionEscrow, err = VerifyEscrowStepPermit(c.key, document, signature, walltime.Now())
	case "storage":
		c.protectionStorage, err = VerifyPBMStorageStepPermit(c.key, document, signature, walltime.Now())
	case "access":
		c.protectionAccess, err = VerifyAccessPermit(c.key, document, signature, walltime.Now())
	case "backup":
		c.protectionBackup, err = VerifyPBMBackupPermit(c.key, document, signature, walltime.Now())
	case "restore-base", "restore-pitr", "recover-catalog", "recover-data", "recover-accounts":
		c.protectionRestore, err = VerifyRestoreRehearsalPermit(c.key, document, signature, walltime.Now())
	default:
		return errControllerChannel
	}
	if err != nil {
		return errControllerChannel
	}
	stage = "protection-write"
	c.protectionPending = kind // Any partial write is uncertain; never dispatch again.
	if writeSignedControllerFrame(c.stream, kind, document, signature) != nil || ctx.Err() != nil {
		return errControllerChannel
	}
	stage = "protection-completion"
	if !stop() || ctx.Err() != nil {
		return errControllerChannel
	}
	return nil
}
func (c *controllerContinuity) verifyProtectionCommand(kind string, document, signature []byte, now time.Time) error {
	if len(c.input.data) == 0 || !hashPattern.MatchString(c.container) {
		return errControllerChannel
	}
	request := c.admission.Request
	if !slices.Contains(c.kinds(), kind) {
		return errControllerChannel
	}
	position := slices.Index(c.kinds(), kind)
	switch kind {
	case "recover-catalog", "recover-data", "recover-accounts":
		verified, err := VerifyRestoreRehearsalPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil || c.protectionCompleted != position || !ValidRecoveryPermit(verified, kind, c.storageRequest(desired), request.MemberDNS, c.recoverCatalog) {
			return errControllerChannel
		}
	case "restore-base", "restore-pitr":
		verified, err := VerifyRestoreRehearsalPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		expected := PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ExpiresAt: request.ExpiresAt}
		p := verified.permit
		if err != nil || c.protectionCompleted != position || p.Kind != kind || p.Request != expected || p.SourceMember == request.MemberDNS+":27017" {
			return errControllerChannel
		}
		if kind == "restore-pitr" && (c.restoreBase == nil || c.restoreBase.Window == nil || p.BackupName != c.restoreBase.Backup.Name || int64(p.OplogSeconds) <= int64(c.restoreBase.Backup.LastWrite.Seconds) || int64(p.OplogSeconds) > int64(c.restoreBase.Window.End.Seconds)) {
			return errControllerChannel
		}
	case "escrow":
		verified, err := VerifyEscrowStepPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedEscrow(c.input.configuration)
		if err != nil || c.protectionCompleted != 0 || c.escrowChain.ValidateNextPermit(verified, desired, c.claim, request.ExpiresAt, now) != nil {
			return errControllerChannel
		}
	case "storage":
		verified, err := VerifyPBMStorageStepPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		expected := PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ExpiresAt: request.ExpiresAt}
		if err != nil || c.storageChain.ValidateNextPermit(verified, desired, expected, request.PBMControllerKeySHA256, now) != nil {
			return errControllerChannel
		}
	case "access":
		verified, err := VerifyAccessPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedAccess(c.input.configuration)
		p := verified.permit
		if err != nil || c.protectionCompleted != position || p.ClaimSHA256 != c.claim || p.ManifestSHA256 != request.ManifestSHA256 || p.ConfigurationSHA256 != desired.SHA256() || p.ValidUntil.After(request.ExpiresAt) {
			return errControllerChannel
		}
	case "backup":
		verified, err := VerifyPBMBackupPermit(c.key, document, signature, now)
		if err != nil {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		expected := PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ExpiresAt: request.ExpiresAt}
		p, o := verified.permit, c.storageReceipt.Observed
		if err != nil || c.protectionCompleted != position || p.Request != expected || o.ConfigID == "" || p.StorageConfigID != o.ConfigID || p.StorageDocumentSHA256 != o.DocumentSHA256 || p.StorageEpoch != o.Epoch {
			return errControllerChannel
		}
	default:
		return errControllerChannel
	}
	return nil
}

func (c *controllerContinuity) reviewProtectionEvent(frame ControllerFrame) error {
	now := walltime.Now()
	switch frame.Kind {
	case "backup-observation":
		if c.protectionCompleted != len(c.kinds()) || c.protectionPending != "" {
			return errControllerChannel
		}
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return errControllerChannel
		}
		_, err = c.backupState.Next(frame.Document, c.claim, c.backupReceipt, desired, c.admission.Request.ReplicaSet, c.admission.Request.ExpiresAt, frame.ObservationTime(now))
		return err
	case "initialized":
		var p initializationEvent
		if c.container != "" || json.Unmarshal(frame.Document, &p) != nil {
			return errControllerChannel
		}
		canonical, err := json.Marshal(p)
		h := p.Heartbeat
		if err != nil || !bytes.Equal(canonical, frame.Document) || p.Schema != "HostControllerInitializationV1" || p.BackupProtectionVerified || p.ClaimReleased || h.Schema != "HostPBMHeartbeatV1" || h.ClaimSHA256 != c.claim || !hashPattern.MatchString(h.ContainerID) {
			return errControllerChannel
		}
		if hostmongo.VerifyHeartbeatReport(h.First, h.Second, hostmongo.Identity{ReplicaSet: c.admission.Request.ReplicaSet, MemberDNS: c.admission.Request.MemberDNS}, c.admission.ObservedAt, h.VerifiedAt, now) != nil {
			return errControllerChannel
		}
	case "protection-ready":
		var p struct {
			Schema      string `json:"schema"`
			ClaimSHA256 string `json:"claimSHA256"`
		}
		if c.container == "" || c.protectionReady || json.Unmarshal(frame.Document, &p) != nil {
			return errControllerChannel
		}
		canonical, err := json.Marshal(p)
		if err != nil || !bytes.Equal(canonical, frame.Document) || p.Schema != "HostControllerProtectionReadyV1" || p.ClaimSHA256 != c.claim {
			return errControllerChannel
		}
	case "protection-result":
		var p protectionResultEvent
		if c.protectionPending == "" || json.Unmarshal(frame.Document, &p) != nil {
			return errControllerChannel
		}
		canonical, err := json.Marshal(p)
		if err != nil || !bytes.Equal(canonical, frame.Document) || p.Schema != "HostControllerProtectionResultV1" || p.Kind != c.protectionPending || p.Terminal {
			return errControllerChannel
		}
		switch p.Kind {
		case "escrow":
			desired, err := host.RenderProvisionedEscrow(c.input.configuration)
			if err != nil {
				return errControllerChannel
			}
			if _, err := c.protectionEscrow.ValidateReceipt(p.Receipt, desired, p.Succeeded, now); err != nil {
				return errControllerChannel
			}
		case "storage":
			desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
			if err != nil {
				return errControllerChannel
			}
			request := c.storageRequest(desired)
			if p.Succeeded {
				_, err = c.storageChain.AcceptReceipt(c.protectionStorage, p.Receipt, desired, request, c.admission.Request.PBMControllerKeySHA256, now)
			} else {
				err = c.storageChain.ValidateFailure(c.protectionStorage, p.Receipt, desired, request, c.admission.Request.PBMControllerKeySHA256, now)
			}
			if err != nil {
				return errControllerChannel
			}
		case "access":
			desired, err := host.RenderProvisionedAccess(c.input.configuration)
			if err != nil || c.protectionAccess.ValidateAccessReceipt(p.Receipt, desired, c.admission.Request.OperationID, p.Succeeded, now) != nil {
				return errControllerChannel
			}
		case "backup":
			desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
			if err != nil || c.protectionBackup.ValidateBackupReceipt(p.Receipt, desired, p.Succeeded, now) != nil {
				return errControllerChannel
			}
		case "recover-accounts":
			desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
			if err != nil {
				return errControllerChannel
			}
			if _, err := c.protectionRestore.ValidateRecoveryAccounts(p.Receipt, p.Succeeded, desired, c.storageReceipt, now); err != nil {
				return errControllerChannel
			}
		case "restore-base", "restore-pitr", "recover-catalog", "recover-data":
			if c.protectionRestore == nil || c.protectionRestore.permit.Kind != p.Kind || c.protectionRestore.ValidateRestoreReceipt(p.Receipt, p.Succeeded) != nil {
				return errControllerChannel
			}
		default:
			return errControllerChannel
		}
		// Independent protection verification and persistence remain mandatory
		// in ObserveHostFrame before acceptance.
	default:
		return errControllerChannel
	}
	return nil
}
func (c *controllerContinuity) acceptProtectionEvent(frame ControllerFrame) error {
	switch frame.Kind {
	case "backup-observation":
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return errControllerChannel
		}
		next, err := c.backupState.Next(frame.Document, c.claim, c.backupReceipt, desired, c.admission.Request.ReplicaSet, c.admission.Request.ExpiresAt, frame.ObservationTime(walltime.Now()))
		if err != nil {
			return errControllerChannel
		}
		c.backupState = next
		if next.Failed() {
			return errControllerChannel
		}
	case "initialized":
		var p initializationEvent
		if json.Unmarshal(frame.Document, &p) != nil {
			return errControllerChannel
		}
		c.container = p.Heartbeat.ContainerID
	case "protection-ready":
		c.protectionReady = true
	case "protection-result":
		var p protectionResultEvent
		if json.Unmarshal(frame.Document, &p) != nil || !p.Succeeded {
			return errControllerChannel
		}
		if p.Kind == "escrow" {
			desired, err := host.RenderProvisionedEscrow(c.input.configuration)
			if err != nil || c.protectionPending != "escrow" || c.protectionCompleted != 0 {
				return errControllerChannel
			}
			next, err := c.escrowChain.AcceptReceipt(c.protectionEscrow, p.Receipt, desired, c.claim, c.admission.Request.ExpiresAt, walltime.Now())
			if err != nil {
				return errControllerChannel
			}
			c.escrowChain = next
			c.protectionEscrow, c.protectionPending = nil, ""
			if next.Complete() {
				c.protectionCompleted++
			}
			return nil
		}
		if p.Kind == "storage" {
			desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
			if err != nil || c.protectionPending != "storage" {
				return errControllerChannel
			}
			next, err := c.storageChain.AcceptReceipt(c.protectionStorage, p.Receipt, desired, c.storageRequest(desired), c.admission.Request.PBMControllerKeySHA256, walltime.Now())
			if err != nil {
				return errControllerChannel
			}
			c.storageChain = next
			c.protectionStorage, c.protectionPending = nil, ""
			if next.Complete() {
				c.storageReceipt = next.FinalStorageReceipt()
				c.protectionCompleted++
			}
			return nil
		}
		if p.Kind == "backup" && json.Unmarshal(p.Receipt, &c.backupReceipt) != nil {
			return errControllerChannel
		}
		if p.Kind == "recover-accounts" {
			desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
			if err != nil {
				return errControllerChannel
			}
			// The backup permit binds the configuration PITR runs under now.
			if c.storageReceipt, err = c.protectionRestore.ValidateRecoveryAccounts(p.Receipt, true, desired, c.storageReceipt, walltime.Now()); err != nil {
				return errControllerChannel
			}
		}
		if p.Kind == "recover-catalog" {
			var r RestoreRehearsalReceipt
			if json.Unmarshal(p.Receipt, &r) != nil {
				return errControllerChannel
			}
			c.recoverCatalog = &r
		}
		if p.Kind == "restore-base" || p.Kind == "restore-pitr" {
			var r RestoreRehearsalReceipt
			if json.Unmarshal(p.Receipt, &r) != nil {
				return errControllerChannel
			}
			if p.Kind == "restore-base" {
				c.restoreBase = &r
			}
			c.restoreReceipts = append(c.restoreReceipts, r)
		}
		c.protectionPending = ""
		c.protectionCompleted++
		if c.input.RestoreRehearsal() && c.protectionCompleted == len(restoreKinds) {
			c.restoreComplete = true
		}
	}
	return nil
}

// kinds is the command order for this enrolled input.
func (c *controllerContinuity) kinds() []string { return c.input.CommandKinds() }

func (c *controllerContinuity) storageRequest(desired host.PBMStorageConfiguration) PBMStorageProtectionRequest {
	r := c.admission.Request
	return PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}
}
