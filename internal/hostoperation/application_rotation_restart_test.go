// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApplicationRotationRestartRequiresEnrolledSignature(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := writeEnrollmentFile(root, "controller-session.pub", public); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "pin", "unsigned", "signature", "domain", "schema", "body-schema", "unknown-envelope", "duplicate-envelope", "trailing-envelope", "unknown-body", "duplicate-body", "trailing-body", "oversized", "nil-root"} {
		t.Run(fault, func(t *testing.T) {
			value := ApplicationRotationRestartAcknowledgement{Schema: "HostApplicationRotationRestartAcknowledgementV1"}
			if fault == "body-schema" {
				value.Schema = "other"
			}
			body, _ := json.Marshal(value)
			switch fault {
			case "unknown-body":
				body = append([]byte(`{"extra":true,`), body[1:]...)
			case "duplicate-body":
				body = append([]byte(`{"schema":"HostApplicationRotationRestartAcknowledgementV1",`), body[1:]...)
			case "trailing-body":
				body = append(body, ' ')
			}
			domain := ApplicationRotationRestartSigningBytes(body)
			if fault == "domain" {
				domain = ApplicationRotationEvidenceSigningBytes(body)
			}
			envelope := ApplicationRotationRestartEnvelope{"HostApplicationRotationRestartEnvelopeV1", body, ed25519.Sign(private, domain)}
			if fault == "schema" {
				envelope.Schema = "other"
			}
			if fault == "unsigned" {
				envelope.Signature = nil
			}
			if fault == "signature" {
				envelope.Signature[0] ^= 1
			}
			raw, _ := json.Marshal(envelope)
			switch fault {
			case "unknown-envelope":
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			case "duplicate-envelope":
				raw = append([]byte(`{"schema":"HostApplicationRotationRestartEnvelopeV1",`), raw[1:]...)
			case "trailing-envelope":
				raw = append(raw, '\n')
			case "oversized":
				raw = make([]byte, MaxApplicationRotationRestartBytes+1)
			}
			pin, target := maintenanceDigest(public), root
			if fault == "pin" {
				pin = strings.Repeat("f", 64)
			}
			if fault == "nil-root" {
				target = nil
			}
			got, err := verifyApplicationRotationRestart(target, pin, raw)
			if (err == nil) != (fault == "none") {
				t.Fatalf("signature boundary: %v", err)
			}
			if fault == "none" && got.digest != maintenanceDigest(body) {
				t.Fatal("digest not bound")
			}
		})
	}
}

func TestApplicationRotationRestartBindsPublicationAndAdmissionWindow(t *testing.T) {
	for _, fault := range []string{"none", "digest", "schema", "request", "publication", "version", "payload", "etag", "before-publication", "future-restart", "future-issue", "expired", "long-window", "past-request", "stale-restart", "non-utc", "zero-time", "expired-request", "missing-history", "missing-policy", "wrong-mode", "wrong-review"} {
		t.Run(fault, func(t *testing.T) {
			root, pin, request, now, h := rotationPublishedFixture(t)
			writeRotationPublishedFixture(t, root, h)
			h, err := loadRotationPublishedHistory(root, pin, request, now)
			if err != nil {
				t.Fatal(err)
			}
			v := ApplicationRotationRestartAcknowledgement{"HostApplicationRotationRestartAcknowledgementV1", request.SHA256(), maintenanceDigest(h.files[5].data), h.result.Version, now, now, now.Add(20 * time.Second)}
			switch fault {
			case "schema":
				v.Schema = "other"
			case "request":
				v.RequestSHA256 = strings.Repeat("f", 64)
			case "publication":
				v.PublicationSHA256 = strings.Repeat("f", 64)
			case "version":
				v.PublishedVersion.Version += "0"
			case "payload":
				v.PublishedVersion.SHA256 = strings.Repeat("f", 64)
			case "etag":
				v.PublishedVersion.Etag = `"other"`
			case "before-publication":
				v.RestartedAt = h.result.RecordedAt.Add(-time.Nanosecond)
			case "future-restart":
				v.RestartedAt = now.Add(time.Second)
			case "future-issue":
				v.IssuedAt = now.Add(time.Second)
			case "expired":
				v.ValidUntil = now
			case "long-window":
				v.ValidUntil = now.Add(30*time.Second + time.Nanosecond)
			case "past-request":
				v.ValidUntil = request.request.ValidUntil.Add(time.Nanosecond)
			case "stale-restart":
				now = now.Add(31 * time.Second)
				v.IssuedAt = now
				v.ValidUntil = now.Add(time.Second)
			case "non-utc":
				v.RestartedAt = now.In(time.FixedZone("offset", 3600))
			case "zero-time":
				v.RestartedAt = time.Time{}
			case "expired-request":
				now = request.request.ValidUntil
			case "missing-history":
				h = nil
			case "missing-policy":
				request.request.Review.Lifecycle = nil
			case "wrong-mode":
				request.request.Review.Lifecycle.RestartMode = "auto"
			case "wrong-review":
				request.request.Review.Schema = "ApplicationRotationReviewV1"
			}
			raw, _ := json.Marshal(v)
			ack := applicationRotationRestart{v, maintenanceDigest(raw)}
			if fault == "digest" {
				ack.digest = strings.Repeat("f", 64)
			}
			if ack.matches(request, h, now) != (fault == "none") {
				t.Fatal("admission boundary", fault)
			}
		})
	}
}

func TestApplicationRotationRestartCannotSupplyNativeAuthority(t *testing.T) {
	if (*ApplicationRotationCustody)(nil).AcceptRestartAcknowledgement(context.Background(), nil) == nil {
		t.Fatal("nil custody accepted")
	}
	s := &ApplicationRotationCustody{restart: &applicationRotationRestart{digest: "untrusted"}}
	if s.AcceptRestartAcknowledgement(context.Background(), nil) == nil || !s.failed || s.restart != nil {
		t.Fatal("replayed acknowledgement retained")
	}
	s = &ApplicationRotationCustody{}
	if s.AcceptRestartAcknowledgement(context.Background(), nil) == nil || !s.failed {
		t.Fatal("missing custody accepted")
	}
	s.restart = &applicationRotationRestart{}
	s.clearRecoveryEvidence()
	if s.restart != nil {
		t.Fatal("phase transition retained testimony")
	}
}
