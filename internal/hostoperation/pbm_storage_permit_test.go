// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func storagePermitFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, PBMStorageProtectionPermit, time.Time) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	r := PBMStorageProtectionRequest{strings.Repeat("a", 64), strings.Repeat("b", 64), "fictional-project", "us-central1-a", "123456789", strings.Repeat("c", 64), strings.Repeat("d", 64), now.Add(5 * time.Minute)}
	return pub, key, PBMStorageProtectionPermit{"HostPBMStorageProtectionV1", r, strings.Repeat("e", 64), now, now.Add(time.Minute)}, now
}

func signStoragePermit(t *testing.T, key ed25519.PrivateKey, permit PBMStorageProtectionPermit) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(permit)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, raw)
}

func TestSignedStoragePermitBindsOriginalRequestAndOwnsBytes(t *testing.T) {
	pub, key, permit, now := storagePermitFixture(t)
	raw, sig := signStoragePermit(t, key, permit)
	verifier, err := VerifyPBMStoragePermit(pub, raw, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	clear(pub)
	clear(raw)
	clear(sig)
	clear(key)
	var evidence struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}
	if json.Unmarshal(verifier.evidence, &evidence) != nil || evidence.Schema != "HostPBMStorageProtectionEvidenceV1" {
		t.Fatal("missing audit evidence")
	}
	replay, err := VerifyPBMStoragePermit(evidence.PublicKey, evidence.Document, evidence.Signature, now)
	if err != nil || !replay.matchesControllerKey(verifier.controllerKeySHA256) || replay.permit != permit {
		t.Fatal("audit evidence cannot independently verify original permit", err)
	}
	digest, err := verifier.VerifyPBMStorageProtection(context.Background(), permit.Request)
	if err != nil || digest != permit.ProtectionSHA256 {
		t.Fatal("verified permit lost immutable evidence", err)
	}
	for _, field := range []string{"claim", "container", "project", "zone", "instance", "manifest", "configuration", "expiry"} {
		request := permit.Request
		switch field {
		case "claim":
			request.ClaimSHA256 = strings.Repeat("f", 64)
		case "container":
			request.ContainerID = strings.Repeat("f", 64)
		case "project":
			request.Project = "foreign-project"
		case "zone":
			request.Zone = "us-central1-b"
		case "instance":
			request.InstanceID = "987654321"
		case "manifest":
			request.ManifestSHA256 = strings.Repeat("f", 64)
		case "configuration":
			request.ConfigurationSHA256 = strings.Repeat("f", 64)
		case "expiry":
			request.ExpiresAt = request.ExpiresAt.Add(time.Second)
		}
		if got, err := verifier.VerifyPBMStorageProtection(context.Background(), request); err == nil || got != "" {
			t.Fatal("foreign request accepted", field)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := verifier.VerifyPBMStorageProtection(ctx, permit.Request); err == nil {
		t.Fatal("cancelled verification accepted")
	}
	verifier.permit.ValidUntil = now.Add(-time.Second)
	if _, err := verifier.VerifyPBMStorageProtection(context.Background(), permit.Request); err == nil {
		t.Fatal("permit reused after expiry")
	}
}

func TestStoragePermitRejectsSignedInvalidOrAmbiguousInput(t *testing.T) {
	pub, key, original, now := storagePermitFixture(t)
	for _, fault := range []string{"schema", "future", "expired", "too_long", "past_approval", "digest", "instance", "duplicate", "unknown", "case", "null", "whitespace", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			permit := original
			switch fault {
			case "schema":
				permit.Schema = "unknown"
			case "future":
				permit.ObservedAt = now.Add(time.Second)
			case "expired":
				permit.ValidUntil = now
			case "too_long":
				permit.ValidUntil = now.Add(5*time.Minute + time.Nanosecond)
				permit.Request.ExpiresAt = now.Add(time.Hour)
			case "past_approval":
				permit.Request.ExpiresAt = now.Add(30 * time.Second)
			case "digest":
				permit.ProtectionSHA256 = "invalid"
			case "instance":
				permit.Request.InstanceID = "instance-name"
			}
			raw, _ := signStoragePermit(t, key, permit)
			switch fault {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"HostPBMStorageProtectionV1","schema":`), 1)
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1)
			case "null":
				raw = bytes.Replace(raw, []byte(`"protectionSHA256":"`+permit.ProtectionSHA256+`"`), []byte(`"protectionSHA256":null`), 1)
			case "whitespace":
				raw = append(raw, ' ')
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			}
			if _, err := VerifyPBMStoragePermit(pub, raw, ed25519.Sign(key, raw), now); err == nil {
				t.Fatal("signed invalid input accepted")
			}
		})
	}
	raw, sig := signStoragePermit(t, key, original)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPBMStoragePermit(other, raw, sig, now); err == nil {
		t.Fatal("untrusted signing key accepted")
	}
	raw[len(raw)-2] ^= 1
	if _, err := VerifyPBMStoragePermit(pub, raw, sig, now); err == nil {
		t.Fatal("tampered signed bytes accepted")
	}
}
