// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// PBMStorageStepReceipt is an authenticated host's public report. Complete
// denotes only this step; only the full chain can certify the storage seal.
type PBMStorageStepReceipt struct {
	FailureStage          string                               `json:"failureStage,omitempty"`
	Schema                string                               `json:"schema"`
	Step                  string                               `json:"step"`
	ClaimSHA256           string                               `json:"claimSHA256"`
	ContainerID           string                               `json:"containerId"`
	ConfigurationSHA256   string                               `json:"configurationSHA256"`
	PermitSHA256          string                               `json:"permitSHA256"`
	PreviousReceiptSHA256 string                               `json:"previousReceiptSHA256"`
	StartedAt             time.Time                            `json:"startedAt"`
	CompletedAt           time.Time                            `json:"completedAt"`
	Complete              bool                                 `json:"complete"`
	Progress              hostmongo.PBMStorageCreationProgress `json:"progress"`
	Storage               PBMStorageReceipt                    `json:"storage"`
}

type storageStepEntry struct {
	permit  SignedPBMStorageStepProtection
	receipt PBMStorageStepReceipt
}

// PBMStorageStepChain retains original permits and immutable ordered receipts.
// Its zero value expects admit. Acceptance does not replace independent cloud
// verification or durable journaling by the controller before the next dispatch.
type PBMStorageStepChain struct{ entries []storageStepEntry }

func (c PBMStorageStepChain) NextStep() string {
	steps := PBMStorageSteps()
	if len(c.entries) >= len(steps) {
		return ""
	}
	return steps[len(c.entries)]
}

func (c PBMStorageStepChain) PreviousReceiptSHA256() string {
	if len(c.entries) == 0 {
		return ""
	}
	raw, _ := json.Marshal(c.entries[len(c.entries)-1].receipt)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ValidateNextPermit requires the independently pinned key and complete original
// request even for the first permit. A later provider observation must follow
// completion of the previous step, not merely issuance of its permit.
func (c PBMStorageStepChain) ValidateNextPermit(v *SignedPBMStorageStepProtection, desired host.PBMStorageConfiguration, request PBMStorageProtectionRequest, keySHA256 string, now time.Time) error {
	if v == nil || !hashPattern.MatchString(v.digest) || len(v.evidence) == 0 || !hashPattern.MatchString(keySHA256) || v.keySHA256 != keySHA256 || !validStorageStepPermit(v.permit, now) || v.permit.Protection.Request != request || desired.SHA256() == "" || desired.SHA256() != request.ConfigurationSHA256 || desired.ManifestRevision() != request.ManifestSHA256 || c.NextStep() == "" || v.permit.Step != c.NextStep() || v.permit.PreviousReceiptSHA256 != c.PreviousReceiptSHA256() {
		return errStoragePermit
	}
	if len(c.entries) > 0 {
		first, last := c.entries[0].permit, c.entries[len(c.entries)-1].receipt
		if v.keySHA256 != first.keySHA256 || request != first.permit.Protection.Request || v.permit.Protection.ObservedAt.Before(last.CompletedAt) {
			return errStoragePermit
		}
	}
	return nil
}

// AcceptReceipt accepts only a successful step that completed within its own
// authority window. Delayed recording cannot renew dispatch authority. Failed
// reports must be preserved separately and never advance this chain.
func (c PBMStorageStepChain) AcceptReceipt(v *SignedPBMStorageStepProtection, raw []byte, desired host.PBMStorageConfiguration, request PBMStorageProtectionRequest, keySHA256 string, now time.Time) (PBMStorageStepChain, error) {
	if v == nil || c.ValidateNextPermit(v, desired, request, keySHA256, v.permit.Protection.ObservedAt) != nil || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 16<<10 {
		return c, errStoragePermit
	}
	var r PBMStorageStepReceipt
	if json.Unmarshal(raw, &r) != nil {
		return c, errStoragePermit
	}
	canonical, err := json.Marshal(r)
	p := v.permit.Protection
	if err != nil || !bytes.Equal(raw, canonical) || r.FailureStage != "" || r.Schema != "HostPBMStorageStepV1" || !r.Complete || r.Step != v.permit.Step || r.ClaimSHA256 != request.ClaimSHA256 || r.ContainerID != request.ContainerID || r.ConfigurationSHA256 != request.ConfigurationSHA256 || r.PermitSHA256 != v.digest || r.PreviousReceiptSHA256 != c.PreviousReceiptSHA256() || !reportTime(r.StartedAt, p.ObservedAt, p.ValidUntil, now) || !reportTime(r.CompletedAt, r.StartedAt, p.ValidUntil, now) || c.validateProgress(v, r, desired) != nil {
		return c, errStoragePermit
	}
	next := PBMStorageStepChain{entries: make([]storageStepEntry, len(c.entries)+1)}
	copy(next.entries, c.entries)
	next.entries[len(c.entries)] = storageStepEntry{*v, r}
	return next, nil
}

func (c PBMStorageStepChain) validateProgress(v *SignedPBMStorageStepProtection, r PBMStorageStepReceipt, desired host.PBMStorageConfiguration) error {
	var prior PBMStorageStepReceipt
	if len(c.entries) > 0 {
		prior = c.entries[len(c.entries)-1].receipt
	}
	p, expected := r.Progress, prior.Progress
	storage := prior.Storage
	switch r.Step {
	case "admit":
	case "intent":
		if !validStorageIntent(p.Intent, desired) {
			return errStoragePermit
		}
		expected.CompletedStep, expected.Intent = "prepare", p.Intent
	case "insert":
		if !p.InsertDispatched || !p.InsertAcknowledged || !reportTime(p.InsertDispatchedAt, r.StartedAt, v.permit.Protection.ValidUntil, r.CompletedAt) || !reportTime(p.InsertAcknowledgedAt, p.InsertDispatchedAt, v.permit.Protection.ValidUntil, r.CompletedAt) {
			return errStoragePermit
		}
		expected.CompletedStep = "insert"
		expected.InsertDispatched, expected.InsertAcknowledged = true, true
		expected.InsertDispatchedAt, expected.InsertAcknowledgedAt = p.InsertDispatchedAt, p.InsertAcknowledgedAt
	case "readback", "record":
		// Validate a real observation under this step's own permit, never
		// reinterpret the readback or record observation under a later one.
		observation := PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: r.ClaimSHA256, ContainerID: r.ContainerID, ProtectionSHA256: v.permit.Protection.ProtectionSHA256, Intent: prior.Progress.Intent, Observed: p.Observed}
		raw, _ := json.Marshal(observation)
		validator := SignedPBMStorageProtection{permit: v.permit.Protection, controllerKeySHA256: v.keySHA256, evidence: v.evidence}
		if validator.ValidateStorageReceipt(raw, desired, true, r.CompletedAt) != nil || p.Observed.ObservedAt.Before(r.StartedAt) {
			return errStoragePermit
		}
		expected.CompletedStep, expected.Observed = r.Step, p.Observed
		if r.Step == "record" {
			storage = observation
		}
	case "verify":
		expected.CompletedStep = "verify"
	case "seal":
	default:
		return errStoragePermit
	}
	if p != expected || r.Storage != storage {
		return errStoragePermit
	}
	return nil
}

func (c PBMStorageStepChain) Complete() bool { return len(c.entries) == len(PBMStorageSteps()) }

// FinalStorageReceipt remains empty until seal; an intermediate durable record
// alone must not authorize access, backup or restore. Its protection digest and
// observation remain bound to the record permit, not the newer seal permit.
func (c PBMStorageStepChain) FinalStorageReceipt() PBMStorageReceipt {
	if !c.Complete() {
		return PBMStorageReceipt{}
	}
	return c.entries[len(c.entries)-1].receipt.Storage
}
