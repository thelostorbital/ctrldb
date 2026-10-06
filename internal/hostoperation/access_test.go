// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func accessPermitFixture(t *testing.T) (*Claim, host.AccessConfiguration, *SignedAccessProtection, AccessProtectionPermit, time.Time) {
	t.Helper()
	c, _, pub, key, escrowPermit, now := escrowPermitFixture(t)
	desired, err := host.RenderProvisionedAccess(protectedConfiguration(t))
	if err != nil {
		t.Fatal(err)
	}
	permit := AccessProtectionPermit{"HostAccessProtectionV1", c.Digest(), desired.ManifestRevision(), desired.SHA256(), strings.Repeat("e", 64), escrowPermit.ProjectNumber, now, now.Add(time.Minute)}
	raw, _ := json.Marshal(permit)
	signed, err := VerifyAccessPermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil || !signed.matches(c, desired, now) {
		t.Fatal("valid access permit refused", err)
	}
	return c, desired, signed, permit, now
}

func TestAccessPermitBindsOriginalKeyClaimAndConfiguration(t *testing.T) {
	c, desired, signed, permit, now := accessPermitFixture(t)
	for name, edit := range map[string]func(*AccessProtectionPermit){
		"schema":        func(p *AccessProtectionPermit) { p.Schema = "HostEscrowProtectionV1" },
		"claim":         func(p *AccessProtectionPermit) { p.ClaimSHA256 = strings.Repeat("0", 64) },
		"configuration": func(p *AccessProtectionPermit) { p.ConfigurationSHA256 = strings.Repeat("0", 64) },
		"long window":   func(p *AccessProtectionPermit) { p.ValidUntil = p.ObservedAt.Add(10 * time.Minute) },
		"project":       func(p *AccessProtectionPermit) { p.ProjectNumber = "0123" },
	} {
		p := permit
		edit(&p)
		copied := *signed
		copied.permit = p
		if copied.matches(c, desired, now) {
			t.Fatal("foreign access permit matched", name)
		}
	}
	if signed.matches(c, desired, now.Add(2*time.Minute)) {
		t.Fatal("expired permit matched")
	}
}

func TestAccessReceiptRequiresEveryProfileProved(t *testing.T) {
	_, desired, signed, permit, now := accessPermitFixture(t)
	good := testAccessReceipt(permit, desired, now)
	raw, _ := json.Marshal(good)
	if err := signed.ValidateAccessReceipt(raw, desired, true, now); err != nil {
		t.Fatal("complete receipt refused", err)
	}
	empty, _ := json.Marshal(AccessReceipt{})
	if signed.ValidateAccessReceipt(empty, desired, false, now) != nil || signed.ValidateAccessReceipt(empty, desired, true, now) == nil {
		t.Fatal("empty report handling")
	}
	cases := map[string]func(*AccessReceipt) bool{
		"wrong password accepted": func(r *AccessReceipt) bool { r.Profiles[0].Proof.WrongPasswordRefused = false; return true },
		"admin readable":          func(r *AccessReceipt) bool { r.Profiles[0].Proof.AdminReadRefused = false; return true },
		"public address":          func(r *AccessReceipt) bool { r.Profiles[0].Proof.Address = "34.1.2.3"; return true },
		"not written":             func(r *AccessReceipt) bool { r.Profiles[0].Proof.WriteReadVerified = false; return true },
		"foreign secret": func(r *AccessReceipt) bool {
			r.Profiles[0].Secret.Version = "projects/" + permit.ProjectNumber + "/secrets/other/versions/1"
			return true
		},
		"ca elsewhere":    func(r *AccessReceipt) bool { r.CA.Version = "projects/1/secrets/x/versions/1"; return true },
		"missing profile": func(r *AccessReceipt) bool { r.Profiles = r.Profiles[:0]; return true },
		"foreign claim":   func(r *AccessReceipt) bool { r.ClaimSHA256 = strings.Repeat("0", 64); return true },
		"user not created": func(r *AccessReceipt) bool {
			r.Profiles[0].Created = false
			return true
		},
	}
	for name, edit := range cases {
		r := testAccessReceipt(permit, desired, now)
		edit(&r)
		raw, _ := json.Marshal(r)
		if signed.ValidateAccessReceipt(raw, desired, true, now) == nil {
			t.Fatal("unproved access accepted", name)
		}
	}
	// A failed report may stop after the secret write and before proof, but
	// it must still be structurally exact.
	partial := testAccessReceipt(permit, desired, now)
	partial.Complete = false
	partial.Profiles[len(partial.Profiles)-1].Created = false
	raw, _ = json.Marshal(partial)
	if signed.ValidateAccessReceipt(raw, desired, false, now) != nil {
		t.Fatal("exact partial failure report refused")
	}
}

func TestGrantAccessRefusesBeforeEscrowAndOnlyOnce(t *testing.T) {
	c, desired, signed, _, _ := accessPermitFixture(t)
	state := &InitializedHost{claim: c}
	if _, err := state.GrantAccess(context.Background(), desired, signed); err == nil || state.accessAttempted {
		t.Fatal("access granted before escrow and initialized PBM")
	}
	state.escrowAttempted = true
	if _, err := state.GrantAccess(context.Background(), desired, signed); err == nil || state.accessAttempted {
		t.Fatal("access granted without a running stack and private address")
	}
}
