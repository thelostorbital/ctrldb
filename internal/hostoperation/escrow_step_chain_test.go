// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEscrowStepChainRequiresAllStepsAndFreshBoundAuthority(t *testing.T) {
	_, desired, _, key, base, now := escrowPermitFixture(t)
	expires := base.ValidUntil.Add(time.Hour)
	var chain EscrowStepChain
	for i, step := range EscrowSteps() {
		observed := now.Add(time.Duration(i) * 4 * time.Minute)
		p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: step, PreviousReceiptSHA256: chain.PreviousReceiptSHA256()}
		p.Protection.ObservedAt, p.Protection.ValidUntil = observed, observed.Add(time.Minute)
		if i < 4 {
			p.Parent = desired.Secrets()[i].Name
		}
		sign := func(p EscrowStepProtectionPermit, signingKey ed25519.PrivateKey) *SignedEscrowStepProtection {
			raw, _ := json.Marshal(p)
			v, err := VerifyEscrowStepPermit(signingKey.Public().(ed25519.PublicKey), raw, ed25519.Sign(signingKey, raw), p.Protection.ObservedAt)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		v := sign(p, key)
		if chain.NextStep() != step || chain.Complete() || chain.Versions() != nil || chain.ValidateNextPermit(v, desired, base.ClaimSHA256, expires, observed) != nil {
			t.Fatalf("valid step %s refused", step)
		}
		if chain.ValidateNextPermit(v, desired, strings.Repeat("f", 64), expires, observed) == nil || chain.ValidateNextPermit(v, desired, base.ClaimSHA256, observed, observed) == nil || chain.ValidateNextPermit(v, desired, base.ClaimSHA256, expires, p.Protection.ValidUntil) == nil {
			t.Fatal("foreign claim or expired authority accepted")
		}
		if i > 0 {
			for _, fault := range []string{"predecessor", "key", "project", "stale observation"} {
				bad, badKey := p, key
				switch fault {
				case "predecessor":
					bad.PreviousReceiptSHA256 = strings.Repeat("f", 64)
				case "key":
					_, badKey, _ = ed25519.GenerateKey(nil)
				case "project":
					bad.Protection.ProjectNumber = "987654321"
				case "stale observation":
					bad.Protection.ObservedAt = now
					bad.Protection.ValidUntil = now.Add(time.Minute)
				}
				badPermit := sign(bad, badKey)
				if chain.ValidateNextPermit(badPermit, desired, base.ClaimSHA256, expires, bad.Protection.ObservedAt) == nil {
					t.Fatalf("accepted %s", fault)
				}
			}
		}
		r := EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: base.ClaimSHA256, ConfigurationSHA256: base.ConfigurationSHA256, Step: step, PermitSHA256: v.digest, PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: observed, CompletedAt: observed.Add(2 * time.Second), Complete: true}
		if i < 4 {
			r.Version = &EscrowVersionWrite{Key: step, Version: "projects/123456789/secrets/" + strings.Split(p.Parent, "/")[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: observed.Add(time.Second), Etag: `"synthetic"`}
		}
		raw, _ := json.Marshal(r)
		prior := chain
		var err error
		// Recording after expiry preserves success completed inside the window.
		chain, err = chain.AcceptReceipt(v, raw, desired, base.ClaimSHA256, expires, p.Protection.ValidUntil.Add(time.Second))
		if err != nil || prior.NextStep() != step || chain.PreviousReceiptSHA256() != escrowStepReceiptDigest(r) {
			t.Fatalf("accept %s: %v", step, err)
		}
		clear(raw)
		if chain.PreviousReceiptSHA256() != escrowStepReceiptDigest(r) {
			t.Fatal("chain aliases input")
		}
		if chain.ValidateNextPermit(v, desired, base.ClaimSHA256, expires, observed) == nil {
			t.Fatal("replayed step accepted")
		}
		failed := r
		failed.Complete, failed.CompletedAt = false, time.Time{}
		raw, _ = json.Marshal(failed)
		unchanged, err := prior.AcceptReceipt(v, raw, desired, base.ClaimSHA256, expires, observed.Add(time.Second))
		if err == nil || unchanged.NextStep() != prior.NextStep() || unchanged.PreviousReceiptSHA256() != prior.PreviousReceiptSHA256() {
			t.Fatal("failed receipt advanced the chain")
		}
	}
	if !chain.Complete() || chain.NextStep() != "" || len(chain.Versions()) != 4 {
		t.Fatal("sealed chain incomplete")
	}
	versions := chain.Versions()
	versions[0].SHA256 = "changed"
	if chain.Versions()[0].SHA256 == "changed" {
		t.Fatal("version output aliases chain")
	}
}
