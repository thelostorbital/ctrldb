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

func TestEscrowStepPermitBindsTargetOrderAndReceiptChain(t *testing.T) {
	c, desired, pub, key, base, now := escrowPermitFixture(t)
	for index, step := range EscrowSteps() {
		p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: step}
		if index > 0 {
			p.PreviousReceiptSHA256 = strings.Repeat("a", 64)
		}
		if index < 4 {
			p.Parent = desired.Secrets()[index].Name
		}
		raw, _ := json.Marshal(p)
		signed, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
		if err != nil || !signed.matches(c, desired, index, p.PreviousReceiptSHA256, now) {
			t.Fatalf("step %s: %v", step, err)
		}
		for _, next := range []int{index - 1, index + 1} {
			if signed.matches(c, desired, next, p.PreviousReceiptSHA256, now) {
				t.Fatal("skipped or repeated step accepted")
			}
		}
		if signed.matches(c, desired, index, strings.Repeat("b", 64), now) || signed.matches(c, desired, index, p.PreviousReceiptSHA256, base.ValidUntil) {
			t.Fatal("foreign predecessor or expired permit accepted")
		}
		copy := signed.Permit()
		copy.Step = "foreign"
		clear(raw)
		if signed.Permit().Step != step || !signed.matches(c, desired, index, p.PreviousReceiptSHA256, now) {
			t.Fatal("permit aliases caller state")
		}
		original := c.record.Request.EscrowControllerKeySHA256
		c.record.Request.EscrowControllerKeySHA256 = strings.Repeat("f", 64)
		if signed.matches(c, desired, index, p.PreviousReceiptSHA256, now) {
			t.Fatal("different claim key accepted")
		}
		c.record.Request.EscrowControllerKeySHA256 = original
		if index < 4 {
			p.Parent = desired.Secrets()[(index+1)%4].Name
			raw, _ = json.Marshal(p)
			foreign, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
			if err != nil || foreign.matches(c, desired, index, p.PreviousReceiptSHA256, now) {
				t.Fatal("different configured target accepted")
			}
		}
	}
}

func TestEscrowStepPermitRejectsSignedMalformedAuthority(t *testing.T) {
	_, desired, pub, key, base, now := escrowPermitFixture(t)
	original := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: "root", Parent: desired.Secrets()[0].Name}
	for _, fault := range []string{"purpose", "step", "first predecessor", "missing predecessor", "seal parent", "parent", "expired", "future", "lifetime", "project", "duplicate", "unknown", "case", "null", "trailing", "signature"} {
		t.Run(fault, func(t *testing.T) {
			p := original
			switch fault {
			case "purpose":
				p.Schema = "HostEscrowProtectionV1"
			case "step":
				p.Step = "retry-root"
			case "first predecessor":
				p.PreviousReceiptSHA256 = strings.Repeat("a", 64)
			case "missing predecessor":
				p.Step = "pbm"
			case "seal parent":
				p.Step, p.PreviousReceiptSHA256 = "seal", strings.Repeat("a", 64)
			case "parent":
				p.Parent = "unbound"
			case "expired":
				p.Protection.ValidUntil = now
			case "future":
				p.Protection.ObservedAt = now.Add(time.Second)
			case "lifetime":
				p.Protection.ValidUntil = now.Add(6 * time.Minute)
			case "project":
				p.Protection.ProjectNumber = "0123"
			}
			raw, _ := json.Marshal(p)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"step":"root",`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"retry":true,`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"step"`), []byte(`"Step"`), 1)
			case "null":
				raw = bytes.Replace(raw, []byte(`"previousReceiptSHA256":""`), []byte(`"previousReceiptSHA256":null`), 1)
			case "trailing":
				raw = append(raw, ' ')
			}
			sig := ed25519.Sign(key, raw)
			if fault == "signature" {
				sig[0] ^= 1
			}
			if _, err := VerifyEscrowStepPermit(pub, raw, sig, now); err == nil {
				t.Fatal("malformed authority accepted")
			}
		})
	}
}
