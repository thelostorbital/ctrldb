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

func rotationEvidenceFixture(t *testing.T) (ParsedApplicationRotationRequest, ApplicationRotationRecoveryObservation, host.PBMStorageConfiguration, applicationAccessHistory, ApplicationRotationControllerEvidence, time.Time) {
	t.Helper()
	_, _, _, history, review := rotationReviewFixture(t)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRequestFixture(t, review)), review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	f := newApplicationRecoveryFixture(t)
	recovery, err := readApplicationRotationRecovery(context.Background(), f.desired, f.id, f.input.Completed, 10*time.Minute, f, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	recovery.Schema, recovery.OperationID, recovery.RequestSHA256, recovery.AuthorizationSHA256, recovery.AutomationSHA256 = "HostApplicationRotationRecoveryV1", review.OperationID, request.SHA256(), review.Observation.AuthorizationSHA256, strings.Repeat("a", 64)
	now := recovery.ObservedAt.Add(time.Millisecond)
	var storage struct {
		Storage struct {
			GCS struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(f.desired.JSON(), &storage) != nil {
		t.Fatal("storage")
	}
	proof := PITRWindowEndByteVerification{Schema: "PITRWindowEndByteVerificationV1", InputSHA256: recovery.WindowEnd.SHA256(), Bucket: storage.Storage.GCS.Bucket, BucketDescriptorSHA256: strings.Repeat("1", 64), BucketSettingsSHA256: strings.Repeat("2", 64), Object: storage.Storage.GCS.Prefix + "/" + recovery.WindowEnd.Chunk.File, Generation: "123456", Metageneration: "1", Size: recovery.WindowEnd.Chunk.Size, DecodedSize: recovery.WindowEnd.Chunk.Size, CRC32C: "AAAAAA==", SHA256: strings.Repeat("3", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	v := ApplicationRotationControllerEvidence{Schema: "HostApplicationRotationControllerEvidenceV1", RequestSHA256: request.SHA256(), RecoverySHA256: recovery.SHA256(), SecretStateSHA256: review.SecretMetadataSHA256, SecretObservationSHA256: strings.Repeat("4", 64), SecretAccessSHA256: strings.Repeat("5", 64), EnabledVersion: history.receipt.Profiles[0].Secret, SecretObservedAt: now, SecretValidUntil: now.Add(time.Minute), WindowEndBytes: proof, IssuedAt: now, ValidUntil: now.Add(10 * time.Second)}
	return request, recovery, f.desired, history, v, now
}

func TestApplicationRotationControllerEvidenceBindsEveryRetainedInput(t *testing.T) {
	request, recovery, desired, history, original, now := rotationEvidenceFixture(t)
	for _, fault := range []string{"none", "secret-overlaps-challenge", "request", "recovery", "secret-state", "secret-observation", "secret-access", "version", "version-hash", "future", "expired", "overlong", "secret-before-request", "secret-expired", "secret-renewal", "bytes-before-challenge", "bytes-after-issue", "bytes-input", "bytes-bucket", "bytes-path", "bytes-generation", "bytes-expired", "stored-recovery", "stored-authorization", "stored-expiry", "stored-storage", "original-history", "request-refresh"} {
		t.Run(fault, func(t *testing.T) {
			v, r, q, h := original, recovery, request, history
			at := now
			switch fault {
			case "request":
				v.RequestSHA256 = strings.Repeat("f", 64)
			case "recovery":
				v.RecoverySHA256 = strings.Repeat("f", 64)
			case "secret-state":
				v.SecretStateSHA256 = strings.Repeat("f", 64)
			case "secret-observation":
				v.SecretObservationSHA256 = "bad"
			case "secret-access":
				v.SecretAccessSHA256 = strings.Repeat("0", 64)
			case "version":
				v.EnabledVersion.Version += "1"
			case "version-hash":
				v.EnabledVersion.SHA256 = strings.Repeat("f", 64)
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
			e := applicationRotationEvidence{v, maintenanceDigest(raw)}
			if e.matches(q, r, desired, h, at) != (fault == "none" || fault == "secret-overlaps-challenge") {
				t.Fatal("retained evidence decision", fault)
			}
			if fault == "none" {
				if e.matches(q, r, desired, h, v.ValidUntil) {
					t.Fatal("expired evidence accepted")
				}
				e.digest = strings.Repeat("f", 64)
				if e.matches(q, r, desired, h, now) {
					t.Fatal("changed internal digest accepted")
				}
			}
		})
	}
}

func TestApplicationRotationEvidenceEnvelopeUsesPinnedKeyAndDistinctDomain(t *testing.T) {
	_, _, _, _, evidence, _ := rotationEvidenceFixture(t)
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
		message := ApplicationRotationEvidenceSigningBytes(raw)
		if wrongDomain {
			message = ApplicationRotationSigningBytes(raw)
		}
		envelope := ApplicationRotationEvidenceEnvelope{"HostApplicationRotationEvidenceEnvelopeV1", raw, ed25519.Sign(key, message)}
		result, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	valid := encode(document, private, false)
	got, err := verifyApplicationRotationEvidenceEnvelope(root, pin, valid)
	if err != nil || got.digest != maintenanceDigest(document) {
		t.Fatal("signed evidence refused", err)
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	for name, raw := range map[string][]byte{
		"unsigned":        document,
		"foreign key":     encode(document, foreign, false),
		"wrong domain":    encode(document, private, true),
		"trailing":        append(bytes.Clone(valid), '\n'),
		"unknown field":   encode(append([]byte(`{"unknown":1,`), document[1:]...), private, false),
		"duplicate field": encode(append([]byte(`{"schema":"HostApplicationRotationControllerEvidenceV1",`), document[1:]...), private, false),
		"tampered":        bytes.Replace(valid, []byte(`"secretStateSHA256":"2222`), []byte(`"secretStateSHA256":"3333`), 1),
		"oversized":       bytes.Repeat([]byte{' '}, MaxApplicationRotationEvidenceBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyApplicationRotationEvidenceEnvelope(root, pin, raw); err == nil {
				t.Fatal("invalid attestation accepted")
			}
		})
	}
	if _, err := verifyApplicationRotationEvidenceEnvelope(root, strings.Repeat("0", 64), valid); err == nil {
		t.Fatal("foreign pin accepted")
	}
	if root.Remove("controller-session.pub") != nil || writeEnrollmentFile(root, "controller-session.pub", foreign.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("replace key")
	}
	if _, err := verifyApplicationRotationEvidenceEnvelope(root, pin, valid); err == nil {
		t.Fatal("replaced key accepted")
	}
}

func TestApplicationRotationEvidencePublicEntryRequiresRetainedNativeCustody(t *testing.T) {
	_, recovery, desired, _, _, _ := rotationEvidenceFixture(t)
	for _, action := range []string{"accept", "refresh", "revalidate", "recovery", "close"} {
		t.Run(action, func(t *testing.T) {
			s := &ApplicationRotationCustody{recovery: &recovery, recoveryStorage: desired, evidence: &applicationRotationEvidence{}}
			var err error
			switch action {
			case "accept":
				err = s.AcceptControllerEvidence(context.Background(), nil)
			case "refresh":
				err = s.Refresh(context.Background(), nil)
			case "revalidate":
				err = s.Revalidate(context.Background())
			case "recovery":
				_, err = s.ObserveRecovery(context.Background())
			case "close":
				err = s.Close()
			}
			if (err == nil) != (action == "close") || !s.failed || s.evidence != nil || s.recovery != nil || s.recoveryStorage.SHA256() != "" {
				t.Fatal("lost custody retained evidence", err)
			}
		})
	}
	var absent *ApplicationRotationCustody
	if absent.AcceptControllerEvidence(context.Background(), nil) != ErrApplicationRotationRequest {
		t.Fatal("nil session")
	}
}
