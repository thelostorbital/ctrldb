// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestStorageStepChainPreservesOriginalInsertAndHistoricalReadbacks(t *testing.T) {
	input, runner, pub, key := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := PBMStorageProtectionRequest{strings.Repeat("a", 64), strings.Repeat("b", 64), runner.Request.Project, runner.Request.Zone, runner.Request.InstanceID, desired.ManifestRevision(), desired.SHA256(), now.Add(10 * time.Minute)}
	var chain PBMStorageStepChain
	var previous PBMStorageStepReceipt
	var record PBMStorageReceipt
	for index, step := range PBMStorageSteps() {
		observed := now.Add(time.Duration(index) * 10 * time.Second)
		p := PBMStorageStepProtectionPermit{"HostPBMStorageStepProtectionV1", PBMStorageProtectionPermit{"HostPBMStorageProtectionV1", request, strings.Repeat(string(rune('a'+index%6)), 64), observed, observed.Add(9 * time.Second)}, step, chain.PreviousReceiptSHA256()}
		sign := func(p PBMStorageStepProtectionPermit) *SignedPBMStorageStepProtection {
			t.Helper()
			raw, _ := json.Marshal(p)
			v, err := VerifyPBMStorageStepPermit(pub, raw, ed25519.Sign(key, raw), p.Protection.ObservedAt)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		v := sign(p)
		if chain.ValidateNextPermit(v, desired, request, v.keySHA256, observed) != nil {
			t.Fatal("fresh next permit rejected", step)
		}
		for _, fault := range []string{"key", "claim", "container", "project", "zone", "instance", "manifest", "configuration", "expiry", "expired", "step", "predecessor", "stale_observation"} {
			if fault == "stale_observation" && index == 0 {
				continue
			}
			bad, expected, pinned, at := p, request, v.keySHA256, observed
			switch fault {
			case "key":
				pinned = strings.Repeat("f", 64)
			case "claim":
				bad.Protection.Request.ClaimSHA256 = strings.Repeat("f", 64)
			case "container":
				bad.Protection.Request.ContainerID = strings.Repeat("f", 64)
			case "project":
				bad.Protection.Request.Project = "another-project"
			case "zone":
				bad.Protection.Request.Zone = "us-central1-b"
			case "instance":
				bad.Protection.Request.InstanceID = "987654321"
			case "manifest":
				bad.Protection.Request.ManifestSHA256 = strings.Repeat("f", 64)
			case "configuration":
				bad.Protection.Request.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "expiry":
				bad.Protection.Request.ExpiresAt = request.ExpiresAt.Add(time.Second)
			case "expired":
				at = p.Protection.ValidUntil
			case "step":
				bad.Step = "seal"
				if step == "seal" {
					bad.Step = "insert"
				}
				bad.PreviousReceiptSHA256 = strings.Repeat("f", 64)
			case "predecessor":
				if index == 0 {
					bad.Step = "intent"
				}
				bad.PreviousReceiptSHA256 = strings.Repeat("f", 64)
			case "stale_observation":
				bad.Protection.ObservedAt = previous.CompletedAt.Add(-time.Nanosecond)
			}
			if chain.ValidateNextPermit(sign(bad), desired, expected, pinned, at) == nil {
				t.Fatal("foreign/stale authority accepted", step, fault)
			}
		}
		r := PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: step, ClaimSHA256: request.ClaimSHA256, ContainerID: request.ContainerID, ConfigurationSHA256: request.ConfigurationSHA256, PermitSHA256: v.digest, PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: observed.Add(time.Second), CompletedAt: observed.Add(5 * time.Second), Complete: true, Progress: previous.Progress, Storage: previous.Storage}
		switch step {
		case "intent":
			r.Progress.CompletedStep = "prepare"
			r.Progress.Intent = testStorageReceipt(p.Protection, observed).Intent
		case "insert":
			r.Progress.CompletedStep = step
			r.Progress.InsertDispatched = true
			r.Progress.InsertAcknowledged = true
			r.Progress.InsertDispatchedAt = observed.Add(2 * time.Second)
			r.Progress.InsertAcknowledgedAt = observed.Add(3 * time.Second)
		case "readback", "record":
			r.Progress.CompletedStep = step
			o := testStorageReceipt(p.Protection, observed.Add(2*time.Second)).Observed
			o.Epoch = r.Progress.Intent.Epoch
			r.Progress.Observed = o
			if step == "record" {
				r.Storage = PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: r.ClaimSHA256, ContainerID: r.ContainerID, ProtectionSHA256: p.Protection.ProtectionSHA256, Intent: r.Progress.Intent, Observed: o}
				record = r.Storage
			}
		case "verify":
			r.Progress.CompletedStep = step
		}
		failure := r
		failure.Complete, failure.CompletedAt, failure.FailureStage = false, time.Time{}, "storage-completion"
		checkFailure := func(candidate PBMStorageStepReceipt, valid bool) {
			t.Helper()
			raw, _ := json.Marshal(candidate)
			if err := chain.ValidateFailure(v, raw, desired, request, v.keySHA256, observed.Add(time.Minute)); (err == nil) != valid {
				t.Fatalf("failure validation step=%s valid=%v error=%v", step, valid, err)
			}
			if _, err := chain.AcceptReceipt(v, raw, desired, request, v.keySHA256, observed.Add(time.Minute)); err == nil {
				t.Fatal("failure advanced chain", step)
			}
		}
		checkFailure(failure, true)
		checkFailure(PBMStorageStepReceipt{FailureStage: "host-recovery", Progress: previous.Progress, Storage: previous.Storage}, true)
		for _, fault := range []string{"claim", "permit", "stage", "complete", "completed", "intent", "previous"} {
			bad := failure
			switch fault {
			case "claim":
				bad.ClaimSHA256 = strings.Repeat("0", 64)
			case "permit":
				bad.PermitSHA256 = strings.Repeat("0", 64)
			case "stage":
				bad.FailureStage = "arbitrary diagnostic text"
			case "complete":
				bad.Complete = true
			case "completed":
				bad.CompletedAt = observed
			case "intent":
				bad.Progress.Intent.DocumentSHA256 = "invalid"
			case "previous":
				bad.PreviousReceiptSHA256 = strings.Repeat("0", 64)
			}
			checkFailure(bad, false)
		}
		if step == "intent" || step == "readback" || step == "record" {
			partial := failure
			partial.Progress.CompletedStep = previous.Progress.CompletedStep
			partial.Storage = previous.Storage
			checkFailure(partial, true)
		}
		if step == "insert" {
			late := failure
			late.Progress.CompletedStep = previous.Progress.CompletedStep
			late.Progress.InsertAcknowledgedAt = p.Protection.ValidUntil.Add(time.Second)
			checkFailure(late, true)
			late.Progress.InsertAcknowledged = false
			checkFailure(late, false)
			late.Progress.InsertAcknowledgedAt = time.Time{}
			checkFailure(late, true)
			late.Progress.InsertDispatchedAt = p.Protection.ValidUntil
			checkFailure(late, false)
		}
		for _, fault := range []string{"failure-stage", "schema", "incomplete", "claim", "container", "config", "permit", "predecessor", "step", "start", "completion", "future", "progress", "intent", "ack", "ack_time", "observation", "storage", "duplicate", "unknown", "trailing"} {
			bad := r
			switch fault {
			case "failure-stage":
				bad.FailureStage = "storage-completion"
			case "schema":
				bad.Schema = "HostPBMStorageV1"
			case "incomplete":
				bad.Complete = false
			case "claim":
				bad.ClaimSHA256 = strings.Repeat("f", 64)
			case "container":
				bad.ContainerID = strings.Repeat("f", 64)
			case "config":
				bad.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "permit":
				bad.PermitSHA256 = strings.Repeat("f", 64)
			case "predecessor":
				bad.PreviousReceiptSHA256 = strings.Repeat("f", 64)
			case "step":
				bad.Step = "retry"
			case "start":
				bad.StartedAt = observed.Add(-time.Nanosecond)
			case "completion":
				bad.CompletedAt = p.Protection.ValidUntil
			case "future":
				bad.CompletedAt = r.CompletedAt.Add(time.Second)
			case "progress":
				bad.Progress.CompletedStep = "retry"
			case "intent":
				bad.Progress.Intent.ConfigID = strings.Repeat("f", 24)
				if step == "intent" {
					bad.Progress.Intent.DocumentSHA256 = "invalid"
				}
			case "ack":
				bad.Progress.InsertAcknowledged = !bad.Progress.InsertAcknowledged
			case "ack_time":
				bad.Progress.InsertAcknowledgedAt = r.StartedAt.Add(-time.Second)
			case "observation":
				bad.Progress.Observed.ObservedAt = r.StartedAt.Add(-time.Second)
			case "storage":
				bad.Storage.ProtectionSHA256 = strings.Repeat("0", 64)
			}
			raw, _ := json.Marshal(bad)
			switch fault {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"complete":`), []byte(`"complete":true,"complete":`), 1)
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "trailing":
				raw = append(raw, ' ')
			}
			unchanged, err := chain.AcceptReceipt(v, raw, desired, request, v.keySHA256, r.CompletedAt)
			if err == nil || unchanged.NextStep() != step || unchanged.PreviousReceiptSHA256() != chain.PreviousReceiptSHA256() {
				t.Fatal("bad receipt advanced chain", step, fault)
			}
		}
		raw, _ := json.Marshal(r)
		old := chain
		chain, err = chain.AcceptReceipt(v, raw, desired, request, v.keySHA256, now.Add(time.Hour))
		if err != nil {
			t.Fatal("valid delayed receipt rejected", step, err)
		}
		if old.NextStep() != step {
			t.Fatal("chain alias mutated prior state")
		}
		if _, err := chain.AcceptReceipt(v, raw, desired, request, v.keySHA256, now.Add(time.Hour)); err == nil {
			t.Fatal("replay accepted", step)
		}
		if step != "seal" && (chain.Complete() || chain.FinalStorageReceipt() != (PBMStorageReceipt{})) {
			t.Fatal("partial chain exposed completion", step)
		}
		previous = r
	}
	if !chain.Complete() || chain.NextStep() != "" || chain.FinalStorageReceipt() != record {
		t.Fatal("seal lost historical record permit binding")
	}
	copy := chain.FinalStorageReceipt()
	copy.ProtectionSHA256 = "changed"
	if chain.FinalStorageReceipt() != record {
		t.Fatal("mutable final receipt")
	}
}
