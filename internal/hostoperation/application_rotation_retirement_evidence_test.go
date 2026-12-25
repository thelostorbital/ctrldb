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

	"github.com/thelostorbital/ctrldb/internal/host"
)

// These tests exercise evidence bindings using already authenticated report
// values. Native handover acquisition and its two samples have separate tests.
func rotationRetirementEvidenceFixture(t *testing.T) (ParsedApplicationRotationRequest, ApplicationRotationRecoveryObservation, host.PBMStorageConfiguration, applicationAccessHistory, ApplicationRotationRetirementEvidence, ApplicationRotationHandoverObservation, time.Time) {
	t.Helper()
	old, recovery, storage, history, base, now := rotationEvidenceFixture(t)
	value := old.request
	value.Review.Schema = "ApplicationRotationReviewV2"
	value.Review.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
	value = rotationRequestFixture(t, value.Review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, value), now)
	if err != nil {
		t.Fatal(err)
	}
	recovery.RequestSHA256 = request.SHA256()
	published := base.EnabledVersion
	published.Version = strings.TrimSuffix(published.Version, "1") + "2"
	published.SHA256 = strings.Repeat("e", 64)
	published.AddedAt = value.IssuedAt
	report := ApplicationRotationHandoverObservation{Schema: "HostApplicationRotationHandoverObservationV1", Converged: true, ObservedAt: recovery.ObservedAt.Add(-time.Millisecond), Second: &ApplicationRotationPublicationObservation{RequestSHA256: request.SHA256(), PublicationSHA256: strings.Repeat("a", 64), PreviousVersion: base.EnabledVersion, PublishedVersion: published}}
	v := ApplicationRotationRetirementEvidence{Schema: "HostApplicationRotationRetirementEvidenceV1", RequestSHA256: request.SHA256(), RecoverySHA256: recovery.SHA256(), SecretStateSHA256: strings.Repeat("b", 64), SecretObservationSHA256: base.SecretObservationSHA256, SecretAccessSHA256: base.SecretAccessSHA256, HandoverSHA256: report.SHA256(), PublicationSHA256: report.Second.PublicationSHA256, PreviousVersion: base.EnabledVersion, PublishedVersion: published, SecretObservedAt: base.SecretObservedAt, SecretValidUntil: base.SecretValidUntil, WindowEndBytes: base.WindowEndBytes, IssuedAt: base.IssuedAt, ValidUntil: base.ValidUntil}
	return request, recovery, storage, history, v, report, now
}

func TestApplicationRotationRetirementEvidenceBindsEveryRetainedInput(t *testing.T) {
	request, recovery, desired, history, original, handover, now := rotationRetirementEvidenceFixture(t)
	for _, fault := range []string{"none", "handover", "publication", "published-version", "unconverged", "recovery-before-handover", "secret-overlaps-challenge", "request", "recovery", "secret-state", "secret-observation", "secret-access", "version", "version-hash", "future", "expired", "overlong", "secret-before-request", "secret-expired", "secret-renewal", "bytes-before-challenge", "bytes-after-issue", "bytes-input", "bytes-bucket", "bytes-path", "bytes-generation", "bytes-expired", "stored-recovery", "stored-authorization", "stored-expiry", "stored-storage", "original-history", "request-refresh"} {
		t.Run(fault, func(t *testing.T) {
			v, r, q, h := original, recovery, request, history
			report := handover
			at := now
			switch fault {
			case "handover":
				v.HandoverSHA256 = strings.Repeat("f", 64)
			case "publication":
				v.PublicationSHA256 = strings.Repeat("f", 64)
			case "published-version":
				v.PublishedVersion.Version += "0"
			case "unconverged":
				report.Converged = false
				v.HandoverSHA256 = report.SHA256()
			case "recovery-before-handover":
				report.ObservedAt = r.ObservedAt.Add(time.Nanosecond)
				v.HandoverSHA256 = report.SHA256()

			case "request":
				v.RequestSHA256 = strings.Repeat("f", 64)
			case "recovery":
				v.RecoverySHA256 = strings.Repeat("f", 64)
			case "secret-state":
				v.SecretStateSHA256 = strings.Repeat("0", 64)
			case "secret-observation":
				v.SecretObservationSHA256 = "bad"
			case "secret-access":
				v.SecretAccessSHA256 = strings.Repeat("0", 64)
			case "version":
				v.PreviousVersion.Version += "1"
			case "version-hash":
				v.PreviousVersion.SHA256 = strings.Repeat("f", 64)
			case "future":
				v.IssuedAt = now.Add(time.Nanosecond)
			case "expired":
				v.ValidUntil = now
			case "overlong":
				v.ValidUntil = now.Add(31 * time.Second)
			case "secret-overlaps-challenge":
				v.SecretObservedAt = request.request.IssuedAt
				v.SecretValidUntil = v.SecretObservedAt.Add(time.Minute)
			case "secret-before-request":
				v.SecretObservedAt = request.request.IssuedAt.Add(-time.Nanosecond)
			case "secret-expired":
				v.SecretValidUntil = now
			case "secret-renewal":
				v.SecretValidUntil = now.Add(time.Minute + time.Nanosecond)
			case "bytes-before-challenge":
				v.WindowEndBytes.ObservedAt = r.ObservedAt.Add(-time.Nanosecond)
			case "bytes-after-issue":
				v.WindowEndBytes.VerifiedAt = v.IssuedAt.Add(time.Nanosecond)
			case "bytes-input":
				v.WindowEndBytes.InputSHA256 = strings.Repeat("f", 64)
			case "bytes-bucket":
				v.WindowEndBytes.Bucket += "-foreign"
			case "bytes-path":
				v.WindowEndBytes.Object = "foreign/" + r.WindowEnd.Chunk.File
			case "bytes-generation":
				v.WindowEndBytes.Generation = "01"
			case "bytes-expired":
				v.WindowEndBytes.ValidUntil = now
			case "stored-recovery":
				r.WindowEnd.Chunk.MetadataID = strings.Repeat("f", 24)
			case "stored-authorization":
				r.AuthorizationSHA256 = strings.Repeat("f", 64)
				v.RecoverySHA256 = r.SHA256()
			case "stored-expiry":
				r.ValidUntil = now
				v.RecoverySHA256 = r.SHA256()
			case "stored-storage":
				r.Storage.ConfigurationSHA256 = strings.Repeat("f", 64)
				v.RecoverySHA256 = r.SHA256()
			case "original-history":
				h.digest = strings.Repeat("f", 64)
			case "request-refresh":
				next := rotationRenewedRequest(t, request.request)
				var err error
				q, err = ParseApplicationRotationRequest(rotationRequestBytes(t, next), next.IssuedAt)
				if err != nil {
					t.Fatal(err)
				}
				at = next.IssuedAt
				if !q.fresh(at) {
					t.Fatal("renewed request fixture expired")
				}
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			e := applicationRotationRetirementEvidence{value: v, digest: maintenanceDigest(raw)}
			if e.matches(q, r, desired, h, report, at) != (fault == "none" || fault == "secret-overlaps-challenge") {
				t.Fatal("retained evidence decision", fault)
			}
			if fault == "none" {
				if e.matches(q, r, desired, h, report, v.ValidUntil) {
					t.Fatal("expired evidence accepted")
				}
				e.digest = strings.Repeat("f", 64)
				if e.matches(q, r, desired, h, report, now) {
					t.Fatal("changed internal digest accepted")
				}
			}
		})
	}
}

func TestApplicationRotationRetirementEvidenceEnvelopeUsesPinnedKeyAndDistinctDomain(t *testing.T) {
	_, _, _, _, evidence, _, _ := rotationRetirementEvidenceFixture(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if root.Close() != nil {
			t.Error("close")
		}
	})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil || writeEnrollmentFile(root, "controller-session.pub", public) != nil {
		t.Fatal("key")
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	document, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(raw []byte, key ed25519.PrivateKey, wrongDomain bool) []byte {
		t.Helper()
		message := ApplicationRotationRetirementEvidenceSigningBytes(raw)
		if wrongDomain {
			message = ApplicationRotationEvidenceSigningBytes(raw)
		}
		envelope := ApplicationRotationRetirementEvidenceEnvelope{"HostApplicationRotationRetirementEvidenceEnvelopeV1", raw, ed25519.Sign(key, message)}
		result, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	valid := encode(document, private, false)
	got, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, valid)
	if err != nil || got.digest != maintenanceDigest(document) {
		t.Fatal("signed evidence refused", err)
	}

	retained, err := got.signedEnvelope(root, pin)
	if err != nil || !bytes.Equal(retained, valid) {
		t.Fatal("authenticated envelope not retained", err)
	}
	clear(retained)
	if _, err := got.signedEnvelope(root, pin); err != nil {
		t.Fatal("caller changed retained envelope", err)
	}
	draftOnly := applicationRotationRetirementEvidence{value: got.value, digest: got.digest}
	if _, err := draftOnly.signedEnvelope(root, pin); err == nil {
		t.Fatal("unsigned draft supplied journal authority")
	}
	changed := got
	changed.value.SecretAccessSHA256 = strings.Repeat("f", 64)
	if _, err := changed.signedEnvelope(root, pin); err == nil {
		t.Fatal("changed evidence supplied journal envelope")
	}
	inputCopy := bytes.Clone(valid)
	detached, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, inputCopy)
	if err != nil {
		t.Fatal(err)
	}
	clear(inputCopy)
	if _, err := detached.signedEnvelope(root, pin); err != nil {
		t.Fatal("input aliases retained envelope", err)
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	for name, raw := range map[string][]byte{
		"unsigned":        document,
		"foreign key":     encode(document, foreign, false),
		"wrong domain":    encode(document, private, true),
		"trailing":        append(bytes.Clone(valid), '\n'),
		"unknown field":   encode(append([]byte(`{"unknown":1,`), document[1:]...), private, false),
		"duplicate field": encode(append([]byte(`{"schema":"HostApplicationRotationRetirementEvidenceV1",`), document[1:]...), private, false),
		"tampered":        bytes.Replace(valid, []byte(`"secretStateSHA256":"bbbb`), []byte(`"secretStateSHA256":"cccc`), 1),
		"oversized":       bytes.Repeat([]byte{' '}, MaxApplicationRotationRetirementEvidenceBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, raw); err == nil {
				t.Fatal("invalid attestation accepted")
			}
		})
	}
	if _, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, strings.Repeat("0", 64), valid); err == nil {
		t.Fatal("foreign pin accepted")
	}
	if root.Remove("controller-session.pub") != nil || writeEnrollmentFile(root, "controller-session.pub", foreign.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("replace key")
	}
	if _, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, valid); err == nil {
		t.Fatal("replaced key accepted")
	}
}

func TestApplicationRotationRetirementEvidencePublicEntryRequiresRetainedNativeCustody(t *testing.T) {
	_, recovery, desired, _, _, _ := rotationEvidenceFixture(t)
	for _, action := range []string{"accept", "refresh", "revalidate", "recovery", "close"} {
		t.Run(action, func(t *testing.T) {
			s := &ApplicationRotationCustody{recovery: &recovery, recoveryStorage: desired, retirementEvidence: &applicationRotationRetirementEvidence{}}
			var err error
			switch action {
			case "accept":
				err = s.AcceptRetirementEvidence(context.Background(), nil)
			case "refresh":
				err = s.Refresh(context.Background(), nil)
			case "revalidate":
				err = s.Revalidate(context.Background())
			case "recovery":
				_, err = s.ObserveRecovery(context.Background())
			case "close":
				err = s.Close()
			}
			if (err == nil) != (action == "close") || !s.failed || s.retirementEvidence != nil || s.recovery != nil || s.recoveryStorage.SHA256() != "" {
				t.Fatal("lost custody retained evidence", err)
			}
		})
	}
	var absent *ApplicationRotationCustody
	if absent.AcceptRetirementEvidence(context.Background(), nil) != ErrApplicationRotationRequest {
		t.Fatal("nil session")
	}
}
