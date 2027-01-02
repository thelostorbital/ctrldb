// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// The private constructor remains unavailable to application callers until a
// concrete provider/approval gate implements this boundary. Issuance requires
// original resource custody, current effective permissions and protection,
// approved exposure, and durable underlying evidence. The second call must
// independently revalidate those conditions immediately before dispatch.
// These callbacks do not write to the host stream or release ownership.
type deploymentHostProtectionGate interface {
	// The permit may not outlive authorizedUntil, the window the caller observed:
	// the gate's own window can be renewed between that observation and issuance.
	IssueHostProtection(context.Context, string, hostoperation.Request, string, string, OwnershipEvidence, time.Time) ([]byte, error)
	RevalidateHostProtection(context.Context, string, hostoperation.Request, OwnershipEvidence, []byte) error
	VerifyHostProtectionResult(context.Context, string, hostoperation.Request, OwnershipEvidence, []byte, []byte) error
}
type deploymentHostProtection struct {
	kind                string
	document, signature []byte
	evidence            OwnershipEvidence
	until               time.Time
	dispatched          bool
}

func (a *deploymentHostAdmission) protectionRequest() (hostoperation.Request, error) {
	var p hostoperation.InitializationAdmission
	if json.Unmarshal(a.document, &p) != nil {
		return hostoperation.Request{}, a.fail()
	}
	return p.Request, nil
}

// kinds is the command order of this enrolled input.
func (a *deploymentHostAdmission) kinds() []string { return a.input.CommandKinds() }

func (a *deploymentHostAdmission) protectionAvailable(kind string) bool {
	kinds := a.kinds()
	return !a.lost && a.recorded && a.protectionReady && sha256Pattern.MatchString(a.container) && a.refresh == nil && a.milestoneCurrent() && a.protectionCompleted >= 0 && a.protectionCompleted < len(kinds) && kind == kinds[a.protectionCompleted]
}
func (a *deploymentHostAdmission) IssueProtection(ctx context.Context, kind string) ([]byte, []byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// refused keeps the first refusing check's fixed name for the session's
	// progress record; it never holds provider or peer text.
	refused := func(reason string, err error) ([]byte, []byte, error) {
		if a.issueFailure == "" {
			a.issueFailure = reason
		}
		return nil, nil, err
	}
	gate, ok := a.gate.(deploymentHostProtectionGate)
	if !ok || ctx == nil || ctx.Err() != nil || !a.protectionAvailable(kind) || a.protection != nil {
		return refused("issue-state", a.fail())
	}
	request, err := a.protectionRequest()
	if err != nil {
		return refused("issue-request", err)
	}
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return refused("issue-observation", err)
	}
	document, err := gate.IssueHostProtection(ctx, kind, request, a.claim, a.container, evidence, authorizedUntil)
	if errors.Is(err, hostoperation.ErrProtectionPending) && len(document) == 0 && ctx.Err() == nil {
		// Evidence collection continues outside the ownership window; this
		// issues and records nothing, so the next refresh may ask again.
		return nil, nil, hostoperation.ErrProtectionPending
	}
	switch {
	case err != nil:
		reason := "issue-gate"
		var named interface{ IssueRefusal() string }
		if errors.As(err, &named) {
			reason += "-" + named.IssueRefusal()
		}
		return refused(reason, a.fail())
	case ctx.Err() != nil:
		return refused("issue-canceled", a.fail())
	case len(document) == 0 || len(document) > 4096:
		return refused("issue-document", a.fail())
	case !evidence.FreshAt(a.clock().UTC()):
		return refused("issue-evidence-expiry", a.fail())
	case !a.protectionAvailable(kind):
		return refused("issue-availability", a.fail())
	}
	document = bytes.Clone(document)
	signature, err := a.signCurrent(ctx, document, evidence, authorizedUntil)
	if err != nil {
		return refused("issue-signature", err)
	}
	until, err := a.validateProtection(kind, document, signature, a.clock().UTC())
	switch {
	case err != nil:
		return refused("issue-permit", a.fail())
	case until.After(authorizedUntil):
		return refused("issue-permit-window", a.fail())
	case ctx.Err() != nil:
		return refused("issue-canceled", a.fail())
	case !a.protectionAvailable(kind):
		return refused("issue-availability", a.fail())
	}
	a.protection = &deploymentHostProtection{kind: kind, document: document, signature: signature, evidence: evidence, until: until}
	return bytes.Clone(document), bytes.Clone(signature), nil
}
func (a *deploymentHostAdmission) validateProtection(kind string, document, signature []byte, now time.Time) (time.Time, error) {
	fail := func() (time.Time, error) { return time.Time{}, invalidBootstrapRecord("host protection binding") }
	request, err := a.protectionRequest()
	if err != nil {
		return fail()
	}
	position := slices.Index(a.kinds(), kind)
	switch kind {
	case "recover-catalog", "recover-data", "recover-accounts":
		verified, err := hostoperation.VerifyRestoreRehearsalPermit(a.public, document, signature, now)
		if err != nil || !a.input.Recovery() {
			return fail()
		}
		desired, err := host.RenderProvisionedPBMStorage(a.input.Configuration())
		if err != nil || a.protectionCompleted != position || !hostoperation.ValidRecoveryPermit(verified, kind, a.storageProtectionRequest(request, desired), request.MemberDNS, a.recoverCatalog) {
			return fail()
		}
		return verified.Permit().ValidUntil, nil
	case "restore-base", "restore-pitr":
		verified, err := hostoperation.VerifyRestoreRehearsalPermit(a.public, document, signature, now)
		if err != nil || !a.input.RestoreRehearsal() {
			return fail()
		}
		p := verified.Permit()
		desired, err := host.RenderProvisionedPBMStorage(a.input.Configuration())
		expected := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: a.claim, ContainerID: a.container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
		if err != nil || a.protectionCompleted != position || p.Kind != kind || p.Request != expected || p.SourceMember == request.MemberDNS+":27017" {
			return fail()
		}
		if kind == "restore-pitr" {
			b := a.restoreBase
			if b == nil || b.Window == nil || p.BackupName != b.Backup.Name || int64(p.OplogSeconds) <= int64(b.Backup.LastWrite.Seconds) || int64(p.OplogSeconds) > int64(b.Window.End.Seconds) {
				return fail()
			}
		}
		return p.ValidUntil, nil
	case "escrow":
		verified, err := hostoperation.VerifyEscrowStepPermit(a.public, document, signature, now)
		desired, configErr := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil || configErr != nil || a.protectionCompleted != 0 || a.escrowChain.ValidateNextPermit(verified, desired, a.claim, a.expires, now) != nil {
			return fail()
		}
		return verified.Permit().Protection.ValidUntil, nil
	case "storage":
		verified, err := hostoperation.VerifyPBMStorageStepPermit(a.public, document, signature, now)
		desired, configErr := host.RenderProvisionedPBMStorage(a.input.Configuration())
		expected := a.storageProtectionRequest(request, desired)
		if err != nil || configErr != nil || a.storageChain.ValidateNextPermit(verified, desired, expected, request.PBMControllerKeySHA256, now) != nil {
			return fail()
		}
		return verified.Permit().Protection.ValidUntil, nil
	case "access":
		if _, err := hostoperation.VerifyAccessPermit(a.public, document, signature, now); err != nil {
			return fail()
		}
		var p hostoperation.AccessProtectionPermit
		if json.Unmarshal(document, &p) != nil {
			return fail()
		}
		desired, err := host.RenderProvisionedAccess(a.input.Configuration())
		if err != nil || a.protectionCompleted != position || p.ClaimSHA256 != a.claim || p.ManifestSHA256 != request.ManifestSHA256 || p.ConfigurationSHA256 != desired.SHA256() || p.ValidUntil.After(a.expires) {
			return fail()
		}
		return p.ValidUntil, nil
	case "backup":
		if _, err := hostoperation.VerifyPBMBackupPermit(a.public, document, signature, now); err != nil {
			return fail()
		}
		var p hostoperation.PBMBackupPermit
		if json.Unmarshal(document, &p) != nil {
			return fail()
		}
		desired, err := host.RenderProvisionedPBMStorage(a.input.Configuration())
		expected := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: a.claim, ContainerID: a.container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
		o := a.storageReceipt.Observed
		if err != nil || a.protectionCompleted != position || p.Request != expected || o.ConfigID == "" || p.StorageConfigID != o.ConfigID || p.StorageDocumentSHA256 != o.DocumentSHA256 || p.StorageEpoch != o.Epoch {
			return fail()
		}
		return p.ValidUntil, nil
	}
	return fail()
}
func (a *deploymentHostAdmission) BeforeProtection(ctx context.Context, kind string, document, signature []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	gate, ok := a.gate.(deploymentHostProtectionGate)
	p := a.protection
	if !ok || ctx == nil || ctx.Err() != nil || !a.protectionAvailable(kind) || p == nil || p.kind != kind || p.dispatched || !bytes.Equal(document, p.document) || !bytes.Equal(signature, p.signature) || !a.clock().UTC().Before(p.until) {
		return a.fail()
	}
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return err
	}
	request, err := a.protectionRequest()
	if err != nil {
		return err
	}
	if p.until.After(authorizedUntil) || gate.RevalidateHostProtection(ctx, kind, request, evidence, bytes.Clone(p.document)) != nil || ctx.Err() != nil || !evidence.FreshAt(a.clock().UTC()) || !a.protectionAvailable(kind) {
		return a.fail()
	}
	if _, err := a.validateProtection(kind, p.document, p.signature, a.clock().UTC()); err != nil {
		return a.fail()
	}
	p.dispatched = true // Consume before any uncertain durable write; never retry.
	record := struct {
		Schema, Kind                       string
		IssuedOwnership, DispatchOwnership json.RawMessage
		Document, Signature                []byte
	}{"DeploymentHostProtectionIntentV1", kind, p.evidence.JSON(), evidence.JSON(), p.document, p.signature}
	if a.write("protection."+p.recordKey()+".intent", record) != nil || ctx.Err() != nil || !a.protectionAvailable(kind) || !a.clock().UTC().Before(p.until) {
		return a.fail()
	}
	return nil
}

var _ hostoperation.ControllerProtectionAuthority = (*deploymentHostAdmission)(nil)

// Called under the admission mutex after original ownership/file checks.
func (a *deploymentHostAdmission) recordProtectionResult(ctx context.Context, frame hostoperation.ControllerFrame) error {
	p := a.protection
	gate, ok := a.gate.(deploymentHostProtectionGate)
	if !ok || p == nil || !p.dispatched || !a.protectionReady {
		return a.fail()
	}
	var result struct {
		Schema    string          `json:"schema"`
		Kind      string          `json:"kind"`
		Receipt   json.RawMessage `json:"receipt"`
		Succeeded bool            `json:"succeeded"`
		Terminal  bool            `json:"terminal"`
	}
	if json.Unmarshal(frame.Document, &result) != nil {
		return a.fail()
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(canonical, frame.Document) || result.Schema != "HostControllerProtectionResultV1" || result.Kind != p.kind || result.Terminal {
		return a.fail()
	}
	now := a.clock().UTC()
	var nextStorage hostoperation.PBMStorageStepChain
	var recoveredStorage hostoperation.PBMStorageReceipt
	switch p.kind {
	case "recover-accounts":
		var permit hostoperation.RestoreRehearsalPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyRestoreRehearsalPermit(a.public, p.document, p.signature, permit.ObservedAt)
		desired, configErr := host.RenderProvisionedPBMStorage(a.input.Configuration())
		if err != nil || configErr != nil {
			return a.fail()
		}
		if recoveredStorage, err = verified.ValidateRecoveryAccounts(result.Receipt, result.Succeeded, desired, a.storageReceipt, now); err != nil {
			return a.fail()
		}
	case "restore-base", "restore-pitr", "recover-catalog", "recover-data":
		var permit hostoperation.RestoreRehearsalPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyRestoreRehearsalPermit(a.public, p.document, p.signature, permit.ObservedAt)
		if err != nil || verified.ValidateRestoreReceipt(result.Receipt, result.Succeeded) != nil {
			return a.fail()
		}
	case "escrow":
		var permit hostoperation.EscrowStepProtectionPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyEscrowStepPermit(a.public, p.document, p.signature, permit.Protection.ObservedAt)
		desired, configErr := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil || configErr != nil || a.protectionCompleted != 0 || a.escrowChain.ValidateNextPermit(verified, desired, a.claim, a.expires, permit.Protection.ObservedAt) != nil {
			return a.fail()
		}
		if _, err := verified.ValidateReceipt(result.Receipt, desired, result.Succeeded, now); err != nil {
			return a.fail()
		}
	case "storage":
		var permit hostoperation.PBMStorageStepProtectionPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyPBMStorageStepPermit(a.public, p.document, p.signature, permit.Protection.ObservedAt)
		desired, configErr := host.RenderProvisionedPBMStorage(a.input.Configuration())
		request, requestErr := a.protectionRequest()
		if err != nil || configErr != nil || requestErr != nil {
			return a.fail()
		}
		expected := a.storageProtectionRequest(request, desired)
		if result.Succeeded {
			nextStorage, err = a.storageChain.AcceptReceipt(verified, result.Receipt, desired, expected, request.PBMControllerKeySHA256, now)
		} else {
			err = a.storageChain.ValidateFailure(verified, result.Receipt, desired, expected, request.PBMControllerKeySHA256, now)
		}
		if err != nil {
			return a.fail()
		}
	case "access":
		var permit hostoperation.AccessProtectionPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyAccessPermit(a.public, p.document, p.signature, permit.ObservedAt)
		desired, configErr := host.RenderProvisionedAccess(a.input.Configuration())
		request, requestErr := a.protectionRequest()
		if err != nil || configErr != nil || requestErr != nil || verified.ValidateAccessReceipt(result.Receipt, desired, request.OperationID, result.Succeeded, now) != nil {
			return a.fail()
		}
	case "backup":
		var permit hostoperation.PBMBackupPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyPBMBackupPermit(a.public, p.document, p.signature, permit.ObservedAt)
		desired, configErr := host.RenderProvisionedPBMStorage(a.input.Configuration())
		if err != nil || configErr != nil || verified.ValidateBackupReceipt(result.Receipt, desired, result.Succeeded, now) != nil {
			return a.fail()
		}
	default:
		return a.fail()
	}
	// Preserve valid partial evidence before revalidation; failure is terminal
	// for this local handle, even when the host reports successful execution.
	if a.write("protection."+p.recordKey()+".result", struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}{"DeploymentHostProtectionResultV1", frame}) != nil {
		return a.fail()
	}
	if !result.Succeeded || ctx.Err() != nil || !a.milestoneCurrent() {
		return a.fail()
	}
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return err
	}
	request, err := a.protectionRequest()
	if err != nil {
		return err
	}
	if !a.clock().UTC().Before(authorizedUntil) || gate.VerifyHostProtectionResult(ctx, p.kind, request, evidence, bytes.Clone(p.document), bytes.Clone(result.Receipt)) != nil || ctx.Err() != nil || !a.milestoneCurrent() || !evidence.FreshAt(a.clock().UTC()) || !a.clock().UTC().Before(authorizedUntil) {
		return a.fail()
	}
	if a.write("protection."+p.recordKey()+".verified", struct {
		Schema    string
		Ownership json.RawMessage
	}{"DeploymentHostProtectionVerifiedV1", evidence.JSON()}) != nil || ctx.Err() != nil || !a.milestoneCurrent() || !a.clock().UTC().Before(authorizedUntil) {
		return a.fail()
	}
	if p.kind == "backup" && json.Unmarshal(result.Receipt, &a.backupReceipt) != nil {
		return a.fail()
	}
	if p.kind == "recover-catalog" || p.kind == "recover-data" {
		var r hostoperation.RestoreRehearsalReceipt
		if json.Unmarshal(result.Receipt, &r) != nil {
			return a.fail()
		}
		if p.kind == "recover-catalog" {
			a.recoverCatalog = &r
		}
		a.recovery = &r
	}
	if p.kind == "recover-accounts" {
		// The backup permit binds the configuration PITR runs under now.
		a.storageReceipt = recoveredStorage
	}
	if p.kind == "restore-base" || p.kind == "restore-pitr" {
		var r hostoperation.RestoreRehearsalReceipt
		if json.Unmarshal(result.Receipt, &r) != nil {
			return a.fail()
		}
		if p.kind == "restore-base" {
			a.restoreBase = &r
		}
		a.restoreReceipts = append(a.restoreReceipts, r)
	}
	switch p.kind {
	case "escrow":
		var permit hostoperation.EscrowStepProtectionPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return a.fail()
		}
		verified, err := hostoperation.VerifyEscrowStepPermit(a.public, p.document, p.signature, permit.Protection.ObservedAt)
		desired, configErr := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil || configErr != nil {
			return a.fail()
		}
		next, err := a.escrowChain.AcceptReceipt(verified, result.Receipt, desired, a.claim, a.expires, a.clock().UTC())
		if err != nil {
			return a.fail()
		}
		a.escrowChain = next
		if next.Complete() {
			a.protectionCompleted++
		}
	case "storage":
		a.storageChain = nextStorage
		if nextStorage.Complete() {
			a.storageReceipt = nextStorage.FinalStorageReceipt()
			a.protectionCompleted++
		}
	default:
		a.protectionCompleted++
	}
	a.protection = nil
	return nil
}

// recordKey is derived only from a previously validated signed permit. Unknown
// values cannot be admitted by validateProtection and never reach journal I/O.
func (p *deploymentHostProtection) recordKey() string {
	if p.kind == "storage" {
		var permit hostoperation.PBMStorageStepProtectionPermit
		if json.Unmarshal(p.document, &permit) != nil {
			return "invalid"
		}
		return "storage." + permit.Step
	}
	if p.kind != "escrow" {
		return p.kind
	}
	var permit hostoperation.EscrowStepProtectionPermit
	if json.Unmarshal(p.document, &permit) != nil {
		return "invalid"
	}
	return "escrow." + permit.Step
}

func (a *deploymentHostAdmission) storageProtectionRequest(request hostoperation.Request, desired host.PBMStorageConfiguration) hostoperation.PBMStorageProtectionRequest {
	return hostoperation.PBMStorageProtectionRequest{ClaimSHA256: a.claim, ContainerID: a.container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
}
