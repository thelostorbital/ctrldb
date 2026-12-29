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
)

func TestEscrowStepReceiptRejectsWrongBindingAndIncompleteSuccess(t *testing.T) {
	_, desired, pub, key, base, now := escrowPermitFixture(t)
	p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: "pbm", Parent: desired.Secrets()[1].Name, PreviousReceiptSHA256: strings.Repeat("c", 64)}
	raw, _ := json.Marshal(p)
	permit, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	version := EscrowVersionWrite{Key: "pbm", Version: "projects/123456789/secrets/" + strings.Split(p.Parent, "/")[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now.Add(time.Second), Etag: `"synthetic"`}
	original := EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: base.ClaimSHA256, ConfigurationSHA256: base.ConfigurationSHA256, Step: p.Step, PermitSHA256: permit.digest, PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now.Add(2 * time.Second), Version: &version, Complete: true}
	observed := now.Add(3 * time.Second)
	for _, fault := range []string{"none", "schema", "claim", "configuration", "step", "permit", "predecessor", "started", "completion", "future completion", "missing version", "version key", "version parent", "version number", "version hash", "version future", "version etag", "incomplete", "duplicate", "unknown", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			r, v := original, version
			r.Version = &v
			switch fault {
			case "schema":
				r.Schema = "HostEscrowWriteV1"
			case "claim":
				r.ClaimSHA256 = strings.Repeat("b", 64)
			case "configuration":
				r.ConfigurationSHA256 = strings.Repeat("b", 64)
			case "step":
				r.Step = "root"
			case "permit":
				r.PermitSHA256 = strings.Repeat("b", 64)
			case "predecessor":
				r.PreviousReceiptSHA256 = strings.Repeat("b", 64)
			case "started":
				r.StartedAt = now.Add(-time.Second)
			case "completion":
				r.CompletedAt = base.ValidUntil
			case "future completion":
				r.CompletedAt = observed.Add(time.Second)
			case "missing version":
				r.Version = nil
			case "version key":
				v.Key = "root"
			case "version parent":
				v.Version = "projects/123456789/secrets/ctrldb-staging-escrow-root/versions/1"
			case "version number":
				v.Version += "x"
			case "version hash":
				v.SHA256 = "unverified"
			case "version future":
				v.AddedAt = r.CompletedAt.Add(time.Second)
			case "version etag":
				v.Etag = "unquoted"
			case "incomplete":
				r.Complete = false
			}
			raw, _ := json.Marshal(r)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"complete":true,`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"retry":true,`), raw[1:]...)
			case "null":
				raw = bytes.Replace(raw, []byte(`"complete":true`), []byte(`"complete":null`), 1)
			case "trailing":
				raw = append(raw, ' ')
			}
			_, err := permit.ValidateReceipt(raw, desired, true, observed)
			if (err == nil) != (fault == "none") {
				t.Fatalf("receipt result: %v", err)
			}
		})
	}
	// A late provider acknowledgement is retained only as terminal evidence.
	late := original
	v := version
	v.AddedAt = base.ValidUntil.Add(time.Second)
	late.Version, late.Complete, late.CompletedAt = &v, false, time.Time{}
	raw, _ = json.Marshal(late)
	if _, err := permit.ValidateReceipt(raw, desired, false, v.AddedAt); err != nil {
		t.Fatal("late acknowledgement lost", err)
	}
	if _, err := permit.ValidateReceipt(raw, desired, true, v.AddedAt); err == nil {
		t.Fatal("late acknowledgement accepted as success")
	}
	late.Complete, late.CompletedAt = true, v.AddedAt
	raw, _ = json.Marshal(late)
	if _, err := permit.ValidateReceipt(raw, desired, true, v.AddedAt); err == nil {
		t.Fatal("expired completion advanced the chain")
	}
}

func TestEscrowSealReceiptRequiresSeparatePermitAndNoVersion(t *testing.T) {
	_, desired, pub, key, base, now := escrowPermitFixture(t)
	p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: "seal", PreviousReceiptSHA256: strings.Repeat("a", 64)}
	raw, _ := json.Marshal(p)
	permit, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	r := EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: base.ClaimSHA256, ConfigurationSHA256: base.ConfigurationSHA256, Step: p.Step, PermitSHA256: permit.digest, PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now.Add(time.Second), Complete: true}
	raw, _ = json.Marshal(r)
	if _, err := permit.ValidateReceipt(raw, desired, true, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	before := escrowStepReceiptDigest(r)
	r.Version = &EscrowVersionWrite{}
	raw, _ = json.Marshal(r)
	if escrowStepReceiptDigest(r) == before {
		t.Fatal("receipt digest did not bind contents")
	}
	if _, err := permit.ValidateReceipt(raw, desired, true, now.Add(2*time.Second)); err == nil {
		t.Fatal("seal receipt smuggled another version")
	}
	empty, _ := json.Marshal(EscrowStepReceipt{})
	if _, err := permit.ValidateReceipt(empty, desired, false, now); err != nil {
		t.Fatal("empty refusal discarded", err)
	}
	if _, err := permit.ValidateReceipt(empty, desired, true, now); err == nil {
		t.Fatal("empty refusal accepted as seal")
	}
}
