// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type applicationRotationDraftFixture struct {
	history  *ApplicationHistory
	key      ed25519.PrivateKey
	signed   []byte
	request  hostoperation.ApplicationRotationRequest
	parsed   hostoperation.ParsedApplicationRotationRequest
	secret   ApplicationSecretAccessObservation
	recovery hostoperation.ApplicationRotationRecoveryObservation
	proof    hostoperation.PITRWindowEndByteVerification
	now      time.Time
}

func rotationDraftFixture(t *testing.T, changes ...func(*hostoperation.ApplicationRotationReview)) applicationRotationDraftFixture {
	t.Helper()
	dir, op, _, key := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return rotationDraftForHistory(t, h, key, changes...)
}

func rotationDraftForHistory(t *testing.T, h *ApplicationHistory, key ed25519.PrivateKey, changes ...func(*hostoperation.ApplicationRotationReview)) applicationRotationDraftFixture {
	t.Helper()
	signed := signedApplicationRotationHostFixture(t, h, key, changes...)
	public := key.Public().(ed25519.PublicKey)
	now := time.Now().UTC()
	request, err := applicationRotationHistoryRequest(h, public, signed, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(request)
	parsed, err := hostoperation.ParseApplicationRotationRequest(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	original, err := h.originalApplicationSecretRequest(request.Review.Profile)
	if err != nil {
		t.Fatal(err)
	}
	claim := original.EnabledVersions[0]
	_, version, ok := escrowVersionIdentity(claim.Version, original.Original.Name, h.source.number)
	if !ok {
		t.Fatal("version fixture")
	}
	metadata := map[string]any{
		"schema": "ApplicationSecretStateV1", "account": request.Review.Account,
		"projectNumber": h.source.number, "configurationSHA256": request.Review.Observation.ConfigurationSHA256,
		"profile": request.Review.Profile,
		"state": applicationSecretState{Sink: escrowSinkMetadata{Identity: original.Original}, LatestVersion: version,
			Enabled: []escrowVersionMetadata{{Key: claim.Key, Version: version, HostReportedSHA256: claim.HostReportedSHA256}}},
	}
	data, _ := json.Marshal(metadata)
	secret := ApplicationSecretAccessObservation{data: []byte("private-access-fixture"), observedAt: now, validUntil: now.Add(time.Minute),
		metadata: ApplicationSecretStateObservation{data: data, digest: backupHash(data), stateSHA: request.Review.SecretMetadataSHA256, observedAt: now, validUntil: now.Add(time.Minute)}}
	secret.digest = backupHash(secret.data)
	storage, err := host.RenderProvisionedPBMStorage(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	var destination struct {
		Storage struct {
			GCS struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(storage.JSON(), &destination) != nil {
		t.Fatal("storage")
	}
	stamp := uint32(now.Unix())
	backup := hostmongo.BackupSnapshot{MetadataID: strings.Repeat("a", 24), MetadataSHA256: strings.Repeat("b", 64), Name: "2026-01-01T00:00:00Z", OperationID: strings.Repeat("c", 24), ConfigurationSHA256: storage.SHA256(), Size: 100, FirstWrite: hostmongo.Timestamp{Seconds: stamp - 90}, LastWrite: hostmongo.Timestamp{Seconds: stamp - 80}, StartedAt: now.Add(-90 * time.Second), CompletedAt: now.Add(-80 * time.Second), ObservedAt: now.Add(-time.Minute)}
	current := backup
	current.ObservedAt = now
	start, end := hostmongo.Timestamp{Seconds: stamp - 11}, hostmongo.Timestamp{Seconds: stamp - 10}
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	replica := h.grant.Configuration().ReplicaSet
	file := fmt.Sprintf("pbmPitr/%s/%s/%s-0.%s-0.oplog.s2", replica, first.Format("20060102"), first.Format("20060102150405"), last.Format("20060102150405"))
	window := hostmongo.PITRWindowEnd{Window: hostmongo.PITRWindow{Backup: current, ReplicaSet: replica, Chunks: 3, Bytes: 20, End: end, IndexSHA256: strings.Repeat("d", 64), ClusterTime: hostmongo.Timestamp{Seconds: stamp}, ObservedAt: now}, Chunk: hostmongo.PITRWindowChunk{MetadataID: strings.Repeat("e", 24), MetadataSHA256: strings.Repeat("f", 64), File: file, Start: start, End: end, Size: 5}}
	recovery := hostoperation.ApplicationRotationRecoveryObservation{Schema: "HostApplicationRotationRecoveryV1", OperationID: request.Review.OperationID, RequestSHA256: parsed.SHA256(), AuthorizationSHA256: h.grant.SHA256(), Storage: hostmongo.PBMStorageSnapshot{ConfigurationSHA256: storage.SHA256()}, RecoveryInput: hostoperation.PITRVerificationInput{Completed: backup}, WindowEnd: window, ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
	proof := hostoperation.PITRWindowEndByteVerification{Schema: "PITRWindowEndByteVerificationV1", InputSHA256: window.SHA256(), Bucket: destination.Storage.GCS.Bucket, BucketDescriptorSHA256: strings.Repeat("1", 64), BucketSettingsSHA256: strings.Repeat("2", 64), Object: destination.Storage.GCS.Prefix + "/" + file, Generation: "123456", Metageneration: "1", Size: 5, DecodedSize: 5, CRC32C: "AAAAAA==", SHA256: strings.Repeat("3", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	return applicationRotationDraftFixture{h, key, signed, request, parsed, secret, recovery, proof, now}
}

func TestDraftOriginalApplicationRotationEvidence(t *testing.T) {
	for _, lifecycle := range []bool{false, true} {
		name := "preparation"
		if lifecycle {
			name = "lifecycle"
		}
		t.Run(name, func(t *testing.T) { testDraftOriginalApplicationRotationEvidence(t, lifecycle) })
	}
}
func testDraftOriginalApplicationRotationEvidence(t *testing.T, lifecycle bool) {
	f := rotationDraftFixture(t, func(r *hostoperation.ApplicationRotationReview) {
		if lifecycle {
			rotationLifecycleReviewFixture(r)
		}
	})
	h, signed, request, parsed, secret, recovery, proof, now := f.history, f.signed, f.request, f.parsed, f.secret, f.recovery, f.proof, f.now
	if lifecycle {
		for _, fault := range []string{"missing-policy", "invalid-policy", "unknown-schema", "policy-on-v1"} {
			review := request.Review
			switch fault {
			case "missing-policy":
				review.Lifecycle = nil
			case "invalid-policy":
				policy := *review.Lifecycle
				policy.RestartMode = "command"
				review.Lifecycle = &policy
			case "unknown-schema":
				review.Schema = "ApplicationRotationReviewV3"
			case "policy-on-v1":
				review.Schema = "ApplicationRotationReviewV1"
			}
			if secret.MatchesRotationReview(review, now) {
				t.Fatal("invalid lifecycle matched secret evidence", fault)
			}
		}
	}
	public := f.key.Public().(ed25519.PublicKey)
	file := recovery.WindowEnd.Chunk.File
	for _, fault := range []string{"none", "request-signature", "recovery-request", "recovery-expired", "bytes-path", "bytes-expired", "secret-before-request", "secret-expired", "secret-digest", "metadata-digest", "foreign-version", "foreign-custody", "metadata-earliest", "secret-earliest", "bytes-earliest", "expired-request"} {
		t.Run(fault, func(t *testing.T) {
			s, r, p, at := secret, recovery, proof, now
			envelope := append([]byte(nil), signed...)
			wantUntil := recovery.ValidUntil
			success := fault == "none" || strings.HasSuffix(fault, "-earliest")
			switch fault {
			case "request-signature":
				envelope[len(envelope)-3] ^= 1
			case "recovery-request":
				r.RequestSHA256 = strings.Repeat("0", 64)
			case "recovery-expired":
				r.ValidUntil = now
			case "bytes-path":
				p.Object = "foreign/" + file
			case "bytes-expired":
				p.ValidUntil = now
			case "secret-before-request":
				s.observedAt = request.IssuedAt.Add(-time.Nanosecond)
			case "secret-expired":
				s.validUntil = now
			case "secret-digest":
				s.digest = strings.Repeat("0", 64)
			case "metadata-digest":
				s.metadata.digest = strings.Repeat("0", 64)
			case "foreign-version", "foreign-custody":
				var wire map[string]any
				_ = json.Unmarshal(secret.metadata.data, &wire)
				var metadata struct{ State applicationSecretState }
				_ = json.Unmarshal(secret.metadata.data, &metadata)
				state := metadata.State
				if fault == "foreign-version" {
					state.LatestVersion += "1"
				} else {
					state.Sink.Identity.CreatedAt = state.Sink.Identity.CreatedAt.Add(time.Second)
				}
				wire["state"] = state
				s.metadata.data, _ = json.Marshal(wire)
				s.metadata.digest = backupHash(s.metadata.data)
			case "metadata-earliest":
				s.metadata.validUntil = now.Add(time.Second)
				wantUntil = s.metadata.validUntil
			case "secret-earliest":
				s.validUntil = now.Add(2 * time.Second)
				wantUntil = s.validUntil
			case "bytes-earliest":
				p.ValidUntil = now.Add(3 * time.Second)
				wantUntil = p.ValidUntil
			case "expired-request":
				at = request.ValidUntil
			}
			value, err := DraftOriginalApplicationRotationEvidence(h, public, envelope, r, s, p, at)
			if (err == nil) != success {
				t.Fatal("draft decision", fault, err)
			}
			if !success {
				if value != (hostoperation.ApplicationRotationControllerEvidence{}) {
					t.Fatal("failure returned draft")
				}
				return
			}
			if value.ValidUntil != wantUntil || value.EnabledVersion != h.receipt.Profiles[0].Secret || value.SecretAccessSHA256 != s.SHA256() || value.RecoverySHA256 != r.SHA256() || value.RequestSHA256 != parsed.SHA256() {
				t.Fatal("lost evidence binding or earliest deadline")
			}
		})
	}
	if _, err := DraftOriginalApplicationRotationEvidence(nil, public, signed, recovery, secret, proof, now); err == nil {
		t.Fatal("missing history")
	}
}

func rotationLifecycleReviewFixture(r *hostoperation.ApplicationRotationReview) {
	r.Schema = "ApplicationRotationReviewV2"
	r.ValidUntil = r.CreatedAt.Add(2 * time.Hour)
	r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 1800, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 300, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}}
}
