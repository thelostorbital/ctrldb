// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestDeploymentProviderStorageStepBinding(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hash := strings.Repeat("a", 64)
	p := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Step: "admit", Protection: hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: hash, ContainerID: hash, ConfigurationSHA256: hash}, ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second)}}
	document, _ := json.Marshal(p)
	good := hostoperation.PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: "admit", ClaimSHA256: hash, ContainerID: hash, ConfigurationSHA256: hash, PermitSHA256: backupHash(document), StartedAt: now, CompletedAt: now, Complete: true}
	for name, mutate := range map[string]func(*hostoperation.PBMStorageStepReceipt){
		"wrong step":          func(r *hostoperation.PBMStorageStepReceipt) { r.Step = "seal" },
		"foreign permit":      func(r *hostoperation.PBMStorageStepReceipt) { r.PermitSHA256 = strings.Repeat("b", 64) },
		"foreign claim":       func(r *hostoperation.PBMStorageStepReceipt) { r.ClaimSHA256 = strings.Repeat("b", 64) },
		"foreign container":   func(r *hostoperation.PBMStorageStepReceipt) { r.ContainerID = strings.Repeat("b", 64) },
		"foreign predecessor": func(r *hostoperation.PBMStorageStepReceipt) { r.PreviousReceiptSHA256 = hash },
		"failed":              func(r *hostoperation.PBMStorageStepReceipt) { r.Complete = false },
		"diagnostic failure":  func(r *hostoperation.PBMStorageStepReceipt) { r.FailureStage = "insert" },
		"expired completion":  func(r *hostoperation.PBMStorageStepReceipt) { r.CompletedAt = p.Protection.ValidUntil },
		"future completion":   func(r *hostoperation.PBMStorageStepReceipt) { r.CompletedAt = now.Add(time.Nanosecond) },
		"before admission":    func(r *hostoperation.PBMStorageStepReceipt) { r.StartedAt = now.Add(-2 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			s := &deploymentHostSession{verified: map[string][]byte{}}
			receipt := good
			mutate(&receipt)
			raw, _ := json.Marshal(receipt)
			if s.acceptStorageStep(document, raw, now) == nil || s.storageStep != 0 || s.receipt != nil || len(s.verified) != 0 {
				t.Fatal("invalid result advanced provider state")
			}
		})
	}
	s := &deploymentHostSession{verified: map[string][]byte{}}
	raw, _ := json.Marshal(good)
	if s.acceptStorageStep(document, append(raw, ' '), now) == nil {
		t.Fatal("noncanonical receipt accepted")
	}
	if err := s.acceptStorageStep(document, raw, now); err != nil || s.storageStep != 1 || s.receipt != nil || len(s.verified) != 0 {
		t.Fatal("admission failed or prematurely sealed storage", err)
	}
	if s.acceptStorageStep(document, raw, now) == nil {
		t.Fatal("replayed admission accepted")
	}
	s.verified["storage.admit"] = raw
	p.Step, p.PreviousReceiptSHA256 = "intent", backupHash(raw)
	p.Protection.ObservedAt = now.Add(-time.Nanosecond)
	document, _ = json.Marshal(p)
	good.Step, good.PreviousReceiptSHA256, good.PermitSHA256 = "intent", p.PreviousReceiptSHA256, backupHash(document)
	raw, _ = json.Marshal(good)
	if s.acceptStorageStep(document, raw, now) == nil || s.storageStep != 1 {
		t.Fatal("observation predating previous completion accepted")
	}
}

func TestDeploymentProviderPublishesStorageOnlyAfterSeal(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := &deploymentHostSession{verified: map[string][]byte{}}
	previous := ""
	for _, step := range hostoperation.PBMStorageSteps() {
		p := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Step: step, PreviousReceiptSHA256: previous, Protection: hostoperation.PBMStorageProtectionPermit{ObservedAt: now, ValidUntil: now.Add(time.Second)}}
		document, _ := json.Marshal(p)
		receipt := hostoperation.PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: step, PermitSHA256: backupHash(document), PreviousReceiptSHA256: previous, StartedAt: now, CompletedAt: now, Complete: true}
		// Control validates the storage payload; this provider check must keep
		// even a supplied payload private until the final step is accepted.
		receipt.Storage.Observed.ConfigID = strings.Repeat("1", 24)
		if step == "seal" {
			invalid := receipt
			invalid.Storage.Observed.ConfigID = ""
			raw, _ := json.Marshal(invalid)
			if s.acceptStorageStep(document, raw, now) == nil || s.receipt != nil || len(s.verified["storage"]) != 0 {
				t.Fatal("empty seal published storage")
			}
		}
		raw, _ := json.Marshal(receipt)
		key := s.protectionKey("storage")
		if err := s.acceptStorageStep(document, raw, now); err != nil {
			t.Fatal(step, err)
		}
		s.verified[key] = raw
		if step != "seal" && (s.receipt != nil || len(s.verified["storage"]) != 0) {
			t.Fatal("intermediate step published storage", step)
		}
		previous = backupHash(raw)
		now = now.Add(time.Second)
	}
	if s.receipt == nil || len(s.verified["storage"]) == 0 || s.protectionKey("storage") != "storage.complete" {
		t.Fatal("seal did not publish normalized storage")
	}
}
