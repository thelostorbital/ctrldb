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

func TestStorageStepPermitOwnsEvidenceAndSeparatesAuthority(t *testing.T) {
	pub, key, base, now := storagePermitFixture(t)
	p := PBMStorageStepProtectionPermit{"HostPBMStorageStepProtectionV1", base, "admit", ""}
	raw, _ := json.Marshal(p)
	sig := ed25519.Sign(key, raw)
	v, err := VerifyPBMStorageStepPermit(pub, raw, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPBMStoragePermit(pub, raw, sig, now); err == nil {
		t.Fatal("step permit accepted as one-shot authority")
	}
	legacy, legacySig := signStoragePermit(t, key, base)
	if _, err := VerifyPBMStorageStepPermit(pub, legacy, legacySig, now); err == nil {
		t.Fatal("one-shot permit accepted as step authority")
	}
	clear(pub)
	clear(raw)
	clear(sig)
	clear(key)
	copy := v.Permit()
	copy.Protection.ValidUntil = now.Add(time.Hour)
	copy.Step = "seal"
	if v.Permit() != p {
		t.Fatal("caller modified verified permit")
	}
	var e struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}
	if json.Unmarshal(v.evidence, &e) != nil || e.Schema != "HostPBMStorageStepProtectionEvidenceV1" {
		t.Fatal("missing owned evidence")
	}
	replay, err := VerifyPBMStorageStepPermit(e.PublicKey, e.Document, e.Signature, now)
	if err != nil || replay.permit != p || replay.digest != v.digest || replay.keySHA256 != v.keySHA256 {
		t.Fatal("original evidence lost", err)
	}
	steps := PBMStorageSteps()
	steps[0] = "seal"
	if PBMStorageSteps()[0] != "admit" {
		t.Fatal("mutable step order")
	}
}

func TestStorageStepPermitRejectsMalformedSignedEvidence(t *testing.T) {
	pub, key, base, now := storagePermitFixture(t)
	for _, fault := range []string{"schema", "step", "first_predecessor", "missing_predecessor", "bad_predecessor", "future", "expired", "extended", "past_approval", "base_schema", "claim", "duplicate", "unknown", "case", "null", "whitespace", "trailing", "oversize", "key", "signature"} {
		t.Run(fault, func(t *testing.T) {
			p := PBMStorageStepProtectionPermit{"HostPBMStorageStepProtectionV1", base, "admit", ""}
			switch fault {
			case "schema":
				p.Schema = "HostPBMStorageProtectionV1"
			case "step":
				p.Step = "retry"
			case "first_predecessor":
				p.PreviousReceiptSHA256 = strings.Repeat("a", 64)
			case "missing_predecessor":
				p.Step = "insert"
			case "bad_predecessor":
				p.Step = "insert"
				p.PreviousReceiptSHA256 = "broken"
			case "future":
				p.Protection.ObservedAt = now.Add(time.Nanosecond)
			case "expired":
				p.Protection.ValidUntil = now
			case "extended":
				p.Protection.ValidUntil = now.Add(5*time.Minute + time.Nanosecond)
				p.Protection.Request.ExpiresAt = now.Add(time.Hour)
			case "past_approval":
				p.Protection.Request.ExpiresAt = now.Add(time.Second)
			case "base_schema":
				p.Protection.Schema = p.Schema
			case "claim":
				p.Protection.Request.ClaimSHA256 = "invalid"
			}
			raw, _ := json.Marshal(p)
			switch fault {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"step":`), []byte(`"step":"admit","step":`), 1)
			case "unknown":
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"step"`), []byte(`"Step"`), 1)
			case "null":
				raw = bytes.Replace(raw, []byte(`"previousReceiptSHA256":""`), []byte(`"previousReceiptSHA256":null`), 1)
			case "whitespace":
				raw = append(raw, ' ')
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			case "oversize":
				raw = append(raw, bytes.Repeat([]byte(" "), 4096)...)
			}
			sig := ed25519.Sign(key, raw)
			trusted := bytes.Clone(pub)
			if fault == "key" {
				trusted[0] ^= 1
			}
			if fault == "signature" {
				sig[0] ^= 1
			}
			if _, err := VerifyPBMStorageStepPermit(trusted, raw, sig, now); err == nil {
				t.Fatal("invalid signed authority accepted")
			}
		})
	}
	for i, step := range PBMStorageSteps() {
		p := PBMStorageStepProtectionPermit{"HostPBMStorageStepProtectionV1", base, step, ""}
		if i > 0 {
			p.PreviousReceiptSHA256 = strings.Repeat("a", 64)
		}
		raw, _ := json.Marshal(p)
		if _, err := VerifyPBMStorageStepPermit(pub, raw, ed25519.Sign(key, raw), now); err != nil {
			t.Fatal(step, err)
		}
	}
}
