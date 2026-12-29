// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// acceptStorageStep runs only after control has verified the signed permit and
// full progress chain. The provider independently binds that result to its
// retained issuance and advances collection without re-signing host evidence.
// Caller holds s.mu.
func (s *deploymentHostSession) acceptStorageStep(document, result []byte, now time.Time) error {
	receipt, err := validateProviderStorageStep(s.storageStep, s.verified, document, result, now)
	if err != nil {
		return err
	}
	if receipt.Step == "seal" {
		if receipt.Storage.Observed.ConfigID == "" {
			return errDeploymentHostSession
		}
		normalized, err := json.Marshal(receipt.Storage)
		if err != nil {
			return errDeploymentHostSession
		}
		storage := receipt.Storage
		s.receipt = &storage
		s.verified["storage"] = normalized
	} else {
		s.storage = nil
	}
	s.storageStep++
	return nil
}

// Signature and progress verification belong to control; this check retains
// the provider's exact issued-step and predecessor binding for both host paths.
func validateProviderStorageStep(index int, verified map[string][]byte, document, result []byte, now time.Time) (hostoperation.PBMStorageStepReceipt, error) {
	steps := hostoperation.PBMStorageSteps()
	if now.IsZero() || now.Location() != time.UTC || index < 0 || index >= len(steps) || len(result) == 0 || len(result) > 16<<10 {
		return hostoperation.PBMStorageStepReceipt{}, errDeploymentHostSession
	}
	var permit hostoperation.PBMStorageStepProtectionPermit
	var receipt hostoperation.PBMStorageStepReceipt
	if json.Unmarshal(document, &permit) != nil || json.Unmarshal(result, &receipt) != nil {
		return hostoperation.PBMStorageStepReceipt{}, errDeploymentHostSession
	}
	canonical, err := json.Marshal(receipt)
	p := permit.Protection
	inWindow := func(t, start time.Time) bool {
		return !t.IsZero() && t.Location() == time.UTC && !t.Before(start) && t.Before(p.ValidUntil) && !t.After(now)
	}
	if err != nil || !bytes.Equal(result, canonical) || permit.Schema != "HostPBMStorageStepProtectionV1" || permit.Step != steps[index] || receipt.Schema != "HostPBMStorageStepV1" || receipt.Step != permit.Step || !receipt.Complete || receipt.FailureStage != "" || receipt.PermitSHA256 != backupHash(document) || receipt.ClaimSHA256 != p.Request.ClaimSHA256 || receipt.ContainerID != p.Request.ContainerID || receipt.ConfigurationSHA256 != p.Request.ConfigurationSHA256 || receipt.PreviousReceiptSHA256 != permit.PreviousReceiptSHA256 || !inWindow(receipt.StartedAt, p.ObservedAt) || !inWindow(receipt.CompletedAt, receipt.StartedAt) {
		return hostoperation.PBMStorageStepReceipt{}, errDeploymentHostSession
	}
	if index > 0 {
		prior := verified["storage."+steps[index-1]]
		var previous hostoperation.PBMStorageStepReceipt
		if json.Unmarshal(prior, &previous) != nil || backupHash(prior) != permit.PreviousReceiptSHA256 || p.ObservedAt.Before(previous.CompletedAt) {
			return hostoperation.PBMStorageStepReceipt{}, errDeploymentHostSession
		}
	}
	if receipt.Step == "seal" && receipt.Storage.Observed.ConfigID == "" {
		return hostoperation.PBMStorageStepReceipt{}, errDeploymentHostSession
	}
	return receipt, nil
}
