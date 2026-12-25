// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestApplicationRotationEnvelopeRequiresOriginalEnrolledKeyAndFreshRequest(t *testing.T) {
	_, _, _, _, review := rotationReviewFixture(t)
	now := review.CreatedAt
	request := rotationRequestBytes(t, rotationRequestFixture(t, review))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := writeEnrollmentFile(root, "controller-session.pub", public); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	envelope := ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", request, ed25519.Sign(private, ApplicationRotationSigningBytes(request))}
	encode := func(e ApplicationRotationEnvelope) []byte {
		t.Helper()
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(envelope)
	got, err := VerifyApplicationRotationEnvelope(root, pin, raw, now)
	if err != nil || got.SHA256() != maintenanceDigest(request) {
		t.Fatal("signed request refused", err)
	}
	if _, err := VerifyApplicationRotationEnvelope(root, pin, raw, now.Add(time.Minute)); err == nil {
		t.Fatal("expired signed request accepted")
	}
	if _, err := VerifyApplicationRotationEnvelope(root, hex.EncodeToString(make([]byte, 32)), raw, now); err == nil {
		t.Fatal("foreign pin accepted")
	}
	for name, changed := range map[string][]byte{
		"noncanonical envelope": append(append([]byte(nil), raw...), '\n'),
		"changed request": func() []byte {
			e := envelope
			e.Request = bytes.Replace(request, []byte(`"operationId":"op-aaaaaaaaaaaaaaaa"`), []byte(`"operationId":"op-bbbbbbbbbbbbbbbb"`), 1)
			return encode(e)
		}(),
		"wrong domain": func() []byte { e := envelope; e.Signature = ed25519.Sign(private, request); return encode(e) }(),
		"signed invalid request": func() []byte {
			e := envelope
			e.Request = append(bytes.Clone(request), '\n')
			e.Signature = ed25519.Sign(private, ApplicationRotationSigningBytes(e.Request))
			return encode(e)
		}(),
		"foreign key": func() []byte {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			e := envelope
			e.Signature = ed25519.Sign(key, ApplicationRotationSigningBytes(request))
			return encode(e)
		}(),
		"unsigned": func() []byte { e := envelope; e.Signature = nil; return encode(e) }(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyApplicationRotationEnvelope(root, pin, changed, now); err == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
	// Durable consent must retain verified bytes independently of caller buffers.
	saved, err := got.authenticatedEnvelope(root, pin, now)
	if err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("verified envelope not retained", err)
	}
	saved[0] = 0
	if again, err := got.authenticatedEnvelope(root, pin, now); err != nil || !bytes.Equal(again, raw) {
		t.Fatal("returned envelope aliases retained consent")
	}
	input := bytes.Clone(raw)
	detached, err := VerifyApplicationRotationEnvelope(root, pin, input, now)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	if saved, err := detached.authenticatedEnvelope(root, pin, now); err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("retained envelope aliases caller input")
	}
	unsigned, err := ParseApplicationRotationRequest(request, now)
	if err != nil {
		t.Fatal(err)
	}
	changed := got
	changed.request.LockGeneration += "0"
	tampered := got
	tampered.envelope = bytes.Clone(raw)
	tampered.envelope[len(raw)-2] ^= 1
	for name, value := range map[string]ParsedApplicationRotationRequest{
		"unsigned": unsigned, "changed-request": changed, "tampered-envelope": tampered,
	} {
		t.Run("durable-"+name, func(t *testing.T) {
			if saved, err := value.authenticatedEnvelope(root, pin, now); err == nil || len(saved) != 0 {
				t.Fatal("invalid durable consent returned")
			}
		})
	}
	if saved, err := got.authenticatedEnvelope(root, pin, got.request.ValidUntil); err == nil || len(saved) != 0 {
		t.Fatal("expired consent persisted")
	}
	// The file is part of the independent enrolled trust root, not selected by
	// the incoming envelope; replacing it invalidates the original pin.
	if err := root.Remove("controller-session.pub"); err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(root, "controller-session.pub", other); err != nil {
		t.Fatal("replace enrolled key", err)
	}
	if _, err := VerifyApplicationRotationEnvelope(root, pin, raw, now); err == nil {
		t.Fatal("replaced enrolled key accepted")
	}
	if saved, err := got.authenticatedEnvelope(root, pin, now); err == nil || len(saved) != 0 {
		t.Fatal("replaced enrolled key supplied durable consent")
	}
}
