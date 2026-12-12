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
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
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
	claim, desired, signed, permit, now := accessPermitFixture(t)
	good := testAccessReceipt(permit, desired, claim.record.Request.OperationID, now)
	raw, _ := json.Marshal(good)
	if err := signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, true, now); err != nil {
		t.Fatal("complete receipt refused", err)
	}
	empty, _ := json.Marshal(AccessReceipt{})
	if signed.ValidateAccessReceipt(empty, desired, claim.record.Request.OperationID, false, now) != nil || signed.ValidateAccessReceipt(empty, desired, claim.record.Request.OperationID, true, now) == nil {
		t.Fatal("empty report handling")
	}
	cases := map[string]func(*AccessReceipt) bool{
		"missing standby":              func(r *AccessReceipt) bool { r.Profiles[0].Standby = hostmongo.ApplicationUserState{}; return true },
		"standby active":               func(r *AccessReceipt) bool { r.Profiles[0].Standby.State = "active"; return true },
		"standby replaced":             func(r *AccessReceipt) bool { r.Profiles[0].Standby.UserID = r.Profiles[0].Identity.UserID; return true },
		"standby foreign owner":        func(r *AccessReceipt) bool { r.Profiles[0].Standby.OperationID = "op-ffffffffffffffff"; return true },
		"standby wrong slot":           func(r *AccessReceipt) bool { r.Profiles[0].Standby.User = r.Profiles[0].User; return true },
		"standby before proof":         func(r *AccessReceipt) bool { r.Profiles[0].Standby.ObservedAt = now.Add(-time.Second); return true },
		"legacy receipt":               func(r *AccessReceipt) bool { r.Schema = "HostAccessWriteV1"; return true },
		"missing identity":             func(r *AccessReceipt) bool { r.Profiles[0].Identity = hostmongo.ApplicationUserState{}; return true },
		"foreign owner":                func(r *AccessReceipt) bool { r.Profiles[0].Identity.OperationID = "op-ffffffffffffffff"; return true },
		"foreign user":                 func(r *AccessReceipt) bool { r.Profiles[0].Identity.User = "foreign-a"; return true },
		"foreign auth database":        func(r *AccessReceipt) bool { r.Profiles[0].Identity.AuthDB = "other"; return true },
		"locked user":                  func(r *AccessReceipt) bool { r.Profiles[0].Identity.State = "authorizationLocked"; return true },
		"zero uuid":                    func(r *AccessReceipt) bool { r.Profiles[0].Identity.UserID = strings.Repeat("0", 32); return true },
		"malformed uuid":               func(r *AccessReceipt) bool { r.Profiles[0].Identity.UserID = "1234"; return true },
		"noncanonical uuid":            func(r *AccessReceipt) bool { r.Profiles[0].Identity.UserID = strings.Repeat("AB", 16); return true },
		"missing authorization digest": func(r *AccessReceipt) bool { r.Profiles[0].Identity.DocumentSHA256 = ""; return true },
		"old observation":              func(r *AccessReceipt) bool { r.Profiles[0].Identity.ObservedAt = now.Add(-time.Second); return true },
		"future observation":           func(r *AccessReceipt) bool { r.Profiles[0].Identity.ObservedAt = now.Add(time.Second); return true },
		"identity after proof":         func(r *AccessReceipt) bool { r.Profiles[0].Proof.ObservedAt = now.Add(-time.Nanosecond); return true },
		"wrong password accepted":      func(r *AccessReceipt) bool { r.Profiles[0].Proof.WrongPasswordRefused = false; return true },
		"admin readable":               func(r *AccessReceipt) bool { r.Profiles[0].Proof.AdminReadRefused = false; return true },
		"public address":               func(r *AccessReceipt) bool { r.Profiles[0].Proof.Address = "34.1.2.3"; return true },
		"not written":                  func(r *AccessReceipt) bool { r.Profiles[0].Proof.WriteReadVerified = false; return true },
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
		r := testAccessReceipt(permit, desired, claim.record.Request.OperationID, now)
		edit(&r)
		raw, _ := json.Marshal(r)
		if signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, true, now) == nil {
			t.Fatal("unproved access accepted", name)
		}
	}
	validRaw, _ := json.Marshal(good)
	for _, bad := range []string{
		strings.Replace(string(validRaw), `"identity":{`, `"Identity":{`, 1),
		strings.Replace(string(validRaw), `"identity":{`, `"identity":{"user":"foreign-a",`, 1),
		strings.Replace(string(validRaw), `"identity":{`, `"identity":{"password":"forbidden",`, 1),
	} {
		if signed.ValidateAccessReceipt([]byte(bad), desired, claim.record.Request.OperationID, true, now) == nil {
			t.Fatal("ambiguous identity encoding accepted")
		}
	}
	for _, operation := range []string{"", "op-invalid", "op-ffffffffffffffff"} {
		raw, _ := json.Marshal(good)
		if signed.ValidateAccessReceipt(raw, desired, operation, true, now) == nil {
			t.Fatal("unbound operation accepted")
		}
	}
	failed := good
	failed.Complete = false
	failedRaw, _ := json.Marshal(failed)
	if signed.ValidateAccessReceipt(failedRaw, desired, claim.record.Request.OperationID, false, now) != nil {
		t.Fatal("acknowledged identity lost on later workflow failure")
	}
	standbyFailure := testAccessReceipt(permit, desired, claim.record.Request.OperationID, now)
	standbyFailure.Complete = false
	standbyFailure.Profiles[len(standbyFailure.Profiles)-1].Standby = hostmongo.ApplicationUserState{}
	standbyRaw, _ := json.Marshal(standbyFailure)
	if signed.ValidateAccessReceipt(standbyRaw, desired, claim.record.Request.OperationID, false, now) != nil {
		t.Fatal("standby failure discarded original active identity")
	}
	// A failed report may stop after the secret write and before proof, but
	// it must still be structurally exact.
	partial := testAccessReceipt(permit, desired, claim.record.Request.OperationID, now)
	partial.Complete = false
	partial.Profiles[len(partial.Profiles)-1].Created = false
	partial.Profiles[len(partial.Profiles)-1].Standby = hostmongo.ApplicationUserState{}
	partial.Profiles[len(partial.Profiles)-1].Identity = hostmongo.ApplicationUserState{}
	partial.Profiles[len(partial.Profiles)-1].Proof = hostmongo.ApplicationAccessProof{}
	raw, _ = json.Marshal(partial)
	if signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, false, now) != nil {
		t.Fatal("exact partial failure report refused")
	}
	// A failed report names its refusing step in fixed words only; a
	// successful report names none.
	partial.FailedStage = "profile-user-create-command-deadline"
	raw, _ = json.Marshal(partial)
	if signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, false, now) != nil {
		t.Fatal("named failure stage refused")
	}
	for _, stage := range []string{"Profile", "user create", "user-create-", "-user", "user--create", "server said: denied", "stage-7"} {
		partial.FailedStage = stage
		raw, _ = json.Marshal(partial)
		if signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, false, now) == nil {
			t.Fatal("free-text failure stage accepted", stage)
		}
	}
	named := good
	named.FailedStage = "final-check-pbm"
	raw, _ = json.Marshal(named)
	if signed.ValidateAccessReceipt(raw, desired, claim.record.Request.OperationID, true, now) == nil {
		t.Fatal("successful report with a failure stage accepted")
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
