// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func admissionFixture(t *testing.T, request Request, now time.Time) (ed25519.PublicKey, ed25519.PrivateKey, InitializationAdmission) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key, InitializationAdmission{"HostInitializationAdmissionV1", request, strings.Repeat("e", 64), now, now.Add(30 * time.Second)}
}
func signAdmission(t *testing.T, pub ed25519.PublicKey, key ed25519.PrivateKey, a InitializationAdmission, now time.Time) *VerifiedAdmission {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAdmission(pub, data, ed25519.Sign(key, data), now)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
func TestAdmissionRejectsUntrustedAndNoncanonicalRequests(t *testing.T) {
	_, request, _, now := fixture(t)
	for _, fault := range []string{"wrong key", "signature", "schema", "unknown", "duplicate", "trailing", "case", "null", "expired", "future", "long window", "past request", "ownership", "script order", "foreign request"} {
		t.Run(fault, func(t *testing.T) {
			pub, key, a := admissionFixture(t, request, now)
			switch fault {
			case "schema":
				a.Schema = "HostEscrowProtectionV1"
			case "expired":
				a.ValidUntil = now
			case "future":
				a.ObservedAt = now.Add(time.Second)
			case "long window":
				// Inside the request expiry, so only the window bound refuses it.
				a.Request.ExpiresAt = now.Add(MaxOwnershipProofValidity + time.Minute)
				a.ValidUntil = now.Add(MaxOwnershipProofValidity + time.Second)
			case "past request":
				a.Request.ExpiresAt = now.Add(20 * time.Second)
			case "ownership":
				a.OwnershipSHA256 = ""
			case "script order":
				a.Request.Scripts = []string{"mdb-root-init", "mdb-rs-init", "mdb-pbm-init"}
			case "foreign request":
				a.Request.InstanceID = "0"
			}
			data, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown":
				data = append([]byte(`{"unknown":true,`), data[1:]...)
			case "duplicate":
				data = append([]byte(`{"schema":"HostInitializationAdmissionV1",`), data[1:]...)
			case "trailing":
				data = append(data, ' ')
			case "case":
				data = bytes.Replace(data, []byte(`"schema"`), []byte(`"Schema"`), 1)
			case "null":
				data = []byte("null")
			}
			signature := ed25519.Sign(key, data)
			if fault == "wrong key" {
				pub, _, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			if fault == "signature" {
				signature[0] ^= 1
			}
			if got, err := VerifyAdmission(pub, data, signature, now); err == nil || got != nil {
				t.Fatal("invalid admission accepted")
			}
		})
	}
}
func TestAdmissionCopiesInputsAndBindsDurableClaim(t *testing.T) {
	root, request, releaseKey, now := fixture(t)
	pub, key, a := admissionFixture(t, request, now)
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, data)
	verified, err := VerifyAdmission(pub, data, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	clear(pub)
	clear(data)
	clear(signature)
	if !verified.matches(request, now) || verified.matches(request, now.Add(30*time.Second)) {
		t.Fatal("input alias or stale admission")
	}
	wrong := request
	wrong.PlanSHA256 = strings.Repeat("f", 64)
	if verified.matches(wrong, now) {
		t.Fatal("different plan admitted")
	}
	claim, err := acquireOnHostAdmitted(context.Background(), root, request, releaseKey, now, fixtureMetadataClient(), verified)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = claim.Close() }()
	if !bytes.Equal(claim.record.Admission, verified.evidenceJSON()) {
		t.Fatal("admission not bound into durable claim")
	}
	if _, err := acquireOnHostAdmitted(context.Background(), root, request, releaseKey, now, fixtureMetadataClient(), verified); err == nil {
		t.Fatal("signed request replay replaced original claim")
	}
	data, err = root.ReadFile(claimName)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte("HostInitializationAdmissionEvidenceV1"), []byte("HostInitializationAdmissionEvidenceV2"), 1)
	if err := root.WriteFile(claimName, data, 0600); err != nil {
		t.Fatal(err)
	}
	if claim.checkOwnership(context.Background()) == nil {
		t.Fatal("changed admission retained custody")
	}
}
func TestAdmissionFailureCreatesNoClaim(t *testing.T) {
	for _, fault := range []string{"tampered", "expired", "canceled", "historical clock"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			if fault == "historical clock" {
				now = now.Add(-time.Minute)
			}
			pub, signer, a := admissionFixture(t, request, now)
			verified := signAdmission(t, pub, signer, a, now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "tampered":
				verified.admission.Request.ManifestSHA256 = strings.Repeat("f", 64)
			case "expired":
				now = now.Add(30 * time.Second)
			case "canceled":
				cancel()
			}
			if _, err := acquireOnHostAdmitted(ctx, root, request, key, now, fixtureMetadataClient(), verified); err == nil {
				t.Fatal("invalid admission created claim")
			}
			if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
				t.Fatal("rejected admission wrote durable claim")
			}
		})
	}
	if _, err := AcquireAdmitted(context.Background(), nil, nil, nil, time.Now().UTC()); err == nil {
		t.Fatal("missing admission accepted")
	}
}
