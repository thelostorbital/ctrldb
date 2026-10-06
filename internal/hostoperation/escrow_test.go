// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// protectedConfiguration is the single-member manifest with escrow (and so
// application access secrets) enabled.
func protectedConfiguration(t *testing.T) config.ProvisioningConfiguration {
	t.Helper()
	data, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), "    target: three-member", "    target: single-member", 1)
	raw = strings.Replace(raw, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	raw = strings.Replace(raw, "secretPrefix: ctrldb-staging", "secretPrefix: ctrldb-staging-escrow-", 1)
	doc, err := config.DecodeManifest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	return configuration
}

func escrowPermitFixture(t *testing.T) (*Claim, host.EscrowConfiguration, ed25519.PublicKey, ed25519.PrivateKey, EscrowProtectionPermit, time.Time) {
	t.Helper()
	desired, err := host.RenderProvisionedEscrow(protectedConfiguration(t))
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, request, releaseKey, now := fixture(t)
	sum := sha256.Sum256(pub)
	request.EscrowControllerKeySHA256 = hex.EncodeToString(sum[:])
	request.ManifestSHA256 = desired.ManifestRevision()
	claim := acquire(t, root, request, releaseKey, now)
	permit := EscrowProtectionPermit{"HostEscrowProtectionV1", claim.Digest(), desired.ManifestRevision(), desired.SHA256(), strings.Repeat("e", 64), "123456789", now, now.Add(time.Minute)}
	return claim, desired, pub, key, permit, now
}

func TestEscrowPermitBindsIndependentOriginalKeyAndConfiguration(t *testing.T) {
	c, desired, pub, key, permit, now := escrowPermitFixture(t)
	raw, err := json.Marshal(permit)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, raw)
	signed, err := VerifyEscrowPermit(pub, raw, sig, now)
	if err != nil || !signed.matches(c, desired, now) {
		t.Fatal("valid permit refused", err)
	}
	clear(pub)
	clear(raw)
	clear(sig)
	clear(key)
	var evidence struct {
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}
	if json.Unmarshal(signed.evidence, &evidence) != nil {
		t.Fatal("evidence")
	}
	replay, err := VerifyEscrowPermit(evidence.PublicKey, evidence.Document, evidence.Signature, now)
	if err != nil || !replay.matches(c, desired, now) {
		t.Fatal("permit evidence aliases caller bytes")
	}
	if signed.matches(c, host.EscrowConfiguration{}, now) || signed.matches(c, desired, permit.ValidUntil) {
		t.Fatal("foreign configuration or expiry accepted")
	}
	original := c.record.Request.EscrowControllerKeySHA256
	for _, pin := range []string{"", strings.Repeat("f", 64), strings.ToUpper(original)} {
		c.record.Request.EscrowControllerKeySHA256 = pin
		if signed.matches(c, desired, now) {
			t.Fatal("untrusted or absent original pin accepted")
		}
	}
	c.record.Request.EscrowControllerKeySHA256 = original
	c.record.Request.ExpiresAt = now.Add(30 * time.Second)
	if signed.matches(c, desired, now) {
		t.Fatal("permit outlived original host authorization")
	}
}

func TestEscrowPermitRejectsSignedAmbiguityAndWrongPurpose(t *testing.T) {
	_, _, pub, key, original, now := escrowPermitFixture(t)
	for _, fault := range []string{"purpose", "future", "expired", "long", "project", "hash", "duplicate", "unknown", "case", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			permit := original
			switch fault {
			case "purpose":
				permit.Schema = "HostPBMStorageProtectionV1"
			case "future":
				permit.ObservedAt = now.Add(time.Second)
			case "expired":
				permit.ValidUntil = now
			case "long":
				permit.ValidUntil = now.Add(6 * time.Minute)
			case "project":
				permit.ProjectNumber = "0123456789"
			case "hash":
				permit.ProtectionSHA256 = "not-evidence"
			}
			raw, err := json.Marshal(permit)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"schema":"HostEscrowProtectionV1",`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"allowReader":true,`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1)
			case "null":
				raw = bytes.Replace(raw, []byte(`"projectNumber":"123456789"`), []byte(`"projectNumber":null`), 1)
			case "trailing":
				raw = append(raw, ' ')
			}
			if _, err := VerifyEscrowPermit(pub, raw, ed25519.Sign(key, raw), now); err == nil {
				t.Fatal("invalid signed permit accepted")
			}
		})
	}
	raw, _ := json.Marshal(original)
	signature := ed25519.Sign(key, raw)
	signature[0] ^= 1
	if _, err := VerifyEscrowPermit(pub, raw, signature, now); err == nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestEscrowOriginalClaimPinIsDurableAndCannotBeReplaced(t *testing.T) {
	c, _, _, _, _, now := escrowPermitFixture(t)
	raw, err := c.root.ReadFile(claimName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"escrowControllerKeySHA256":"`+c.record.Request.EscrowControllerKeySHA256+`"`)) {
		t.Fatal("pin absent from claim")
	}
	for _, pin := range []string{"invalid", strings.Repeat("E", 64), strings.Repeat("e", 63)} {
		r := c.record.Request
		r.EscrowControllerKeySHA256 = pin
		if validRequest(r, now) {
			t.Fatal("invalid key pin admitted")
		}
	}
	changed := bytes.Replace(raw, []byte(c.record.Request.EscrowControllerKeySHA256), []byte(strings.Repeat("f", 64)), 1)
	if c.root.WriteFile(claimName, changed, 0600) != nil || c.checkOwnership(context.Background()) == nil {
		t.Fatal("claim pin replacement accepted")
	}
}

func TestEscrowPublicGateRefusesIncompleteNativeStateWithoutWrites(t *testing.T) {
	c, desired, pub, key, p, now := escrowPermitFixture(t)
	raw, _ := json.Marshal(p)
	permit, err := VerifyEscrowPermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(c.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []*InitializedHost{nil, {}, {closed: true}, {claim: c}, {claim: c, escrowAttempted: true}} {
		got, err := state.Escrow(context.Background(), desired, permit)
		if err == nil || got.Complete || len(got.Versions) != 0 {
			t.Fatal("incomplete native state exposed secrets")
		}
	}
	after, err := os.ReadDir(c.root.Name())
	if err != nil || len(after) != len(before) {
		t.Fatal("rejected admission wrote records")
	}
}

func TestEscrowAcknowledgementPersistsAfterAuthorizationExpiry(t *testing.T) {
	c, _, _, _, _, _ := escrowPermitFixture(t)
	a := escrowAuthority{state: &InitializedHost{claim: c}}
	for _, name := range []string{"host.escrow.protection.json", "host.escrow.intent.json", "host.escrow.root.intent.json"} {
		if err := a.writeRecordLocked(name, struct {
			Schema string `json:"schema"`
		}{"SyntheticLocalEvidence"}); err != nil {
			t.Fatal(err)
		}
	}
	// Only local recording is exercised here. No cloud mutation or native
	// authorization is faked; fresh dispatch still requires the public gate.
	c.record.Request.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	value := EscrowVersionWrite{Key: "root", Version: "projects/123456789/secrets/ctrldb-staging-escrow-root/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: time.Now().UTC(), Etag: `"synthetic"`}
	if err := a.recordAcknowledgement("host.escrow.root.result.json", value); err != nil {
		t.Fatal("provider acknowledgement lost after expiry", err)
	}
	if _, err := c.root.Lstat("host.escrow.root.result.json"); err != nil {
		t.Fatal(err)
	}
	if err := a.recordAcknowledgement("host.escrow.root.result.json", value); err == nil {
		t.Fatal("acknowledgement record overwritten")
	}
}
