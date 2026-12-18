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

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// Synthetic history exercises the read boundary only; it cannot construct native
// mutation authority or demonstrate that a Secret Manager write took place.
func rotationPublishedFixture(t *testing.T, advance ...time.Duration) (*os.Root, string, ParsedApplicationRotationRequest, time.Time, *rotationPublishedHistory) {
	t.Helper()
	_, _, _, original, review := rotationReviewFixture(t)
	review.Schema = "ApplicationRotationReviewV2"
	review.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 30, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if writeEnrollmentFile(root, "controller-session.pub", public) != nil {
		t.Fatal("key")
	}
	pin := maintenanceDigest(public)
	request := rotationRequestBytes(t, rotationRequestFixture(t, review))
	envelope, err := json.Marshal(ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", request, ed25519.Sign(private, ApplicationRotationSigningBytes(request))})
	if err != nil {
		t.Fatal(err)
	}
	current, err := VerifyApplicationRotationEnvelope(root, pin, envelope, review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	at := review.CreatedAt.Add(time.Second)
	profile := original.desired.Profiles()[0]
	pair := review.Observation.Pairs[0]
	active := hostmongo.ApplicationUser{Name: profile.User, Role: profile.Role, Databases: profile.Databases, OperationID: pair.A.OperationID}
	standby := hostmongo.ApplicationUser{Name: profile.StandbyUser, Role: profile.Role, Databases: profile.Databases, OperationID: pair.B.OperationID}
	desired := hostmongo.ApplicationRotationPreparation{OperationID: review.OperationID, Users: []hostmongo.ApplicationUser{active, standby}, Active: active, Standby: standby, ActiveBefore: pair.A, StandbyBefore: pair.B}
	raw, _ := json.Marshal(desired)
	intent := hostmongo.ApplicationRotationPrepareIntent{OperationID: review.OperationID, ConfigurationSHA256: maintenanceDigest(raw), Active: pair.A, Standby: pair.B, CredentialSHA256: strings.Repeat("f", 64), StartedAt: at}
	prepared := hostmongo.ApplicationRotationPrepared{Intent: intent, Standby: pair.B}
	prepared.Standby.State = "active"
	prepared.Standby.ObservedAt = at
	h := &rotationPublishedHistory{}
	h.preparation = rotationPrepareIntentRecord{Schema: "HostApplicationRotationPrepareIntentV2", AuthorizationSHA256: review.Observation.AuthorizationSHA256, Request: current.request, RequestEnvelope: envelope, Desired: desired, Intent: intent, RecordedAt: at, ControllerEvidence: ApplicationRotationControllerEvidence{EnabledVersion: original.receipt.Profiles[0].Secret}}
	h.prepared = rotationPreparedRecord{Schema: "HostApplicationRotationPreparedV1", Prepared: prepared, RecordedAt: at}
	h.credentialIntent = rotationCredentialIntentRecord{Schema: "HostApplicationRotationCredentialIntentV1", User: standby.Name, Address: "10.0.0.4", CredentialSHA256: intent.CredentialSHA256, RecordedAt: at}
	h.credentialResult = rotationCredentialResultRecord{Schema: "HostApplicationRotationCredentialResultV1", Proof: hostmongo.ApplicationAccessProof{User: standby.Name, Address: "10.0.0.4", Database: standby.Databases[0], Authenticated: true, WrongPasswordRefused: true, AdminReadRefused: true, WriteReadVerified: standby.Role == "readWrite", ObservedAt: at}, RecordedAt: at}
	h.publication = rotationPublicationIntent{Schema: "HostApplicationRotationPublicationIntentV1", RequestSHA256: current.SHA256(), PreviousVersion: h.preparation.ControllerEvidence.EnabledVersion, Parent: review.Secret, PayloadSHA256: strings.Repeat("e", 64), StartedAt: at}
	h.result = rotationPublicationResult{Schema: "HostApplicationRotationPublicationResultV1", Version: EscrowVersionWrite{Key: "app-" + profile.Name, Version: "projects/" + review.Observation.Resources.ProjectNumber + "/secrets/" + strings.Split(review.Secret, "/")[3] + "/versions/2", SHA256: h.publication.PayloadSHA256, AddedAt: at, Etag: `"synthetic"`}, RecordedAt: at}
	now := at.Add(time.Second)
	if len(advance) > 0 {
		next := current.request
		next.IssuedAt = review.CreatedAt.Add(advance[0])
		next.ValidUntil = next.IssuedAt.Add(time.Minute)
		raw := rotationRequestBytes(t, next)
		envelope, err := json.Marshal(ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", raw, ed25519.Sign(private, ApplicationRotationSigningBytes(raw))})
		if err != nil {
			t.Fatal(err)
		}
		now = next.IssuedAt.Add(time.Second)
		current, err = VerifyApplicationRotationEnvelope(root, pin, envelope, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	return root, pin, current, now, h
}

func writeRotationPublishedFixture(t *testing.T, root *os.Root, h *rotationPublishedHistory) {
	t.Helper()
	values := []any{&h.preparation, &h.prepared, &h.credentialIntent, &h.credentialResult, &h.publication, &h.result}
	links := []*string{&h.prepared.IntentSHA256, &h.credentialIntent.PreparedSHA256, &h.credentialResult.IntentSHA256, &h.publication.CredentialProofSHA256, &h.result.IntentSHA256}
	for i, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(rotationPreparationNames[i], raw, 0600); err != nil {
			t.Fatal(err)
		}
		if i < len(links) {
			*links[i] = maintenanceDigest(raw)
		}
	}
}

func TestApplicationRotationPublishedHistoryRejectsInconsistentChains(t *testing.T) {
	for _, fault := range []string{"none", "old-schema", "unsigned", "changed-consent", "wrong-request", "wrong-prepared", "wrong-user", "wrong-password-proof", "wrong-parent", "wrong-payload", "same-version", "foreign-version", "version-alias", "late-dispatch", "future-result", "out-of-order", "unknown-field", "duplicate-field", "trailing", "missing", "unknown-file", "mode", "symlink", "broken-link", "expired-current"} {
		t.Run(fault, func(t *testing.T) {
			root, pin, current, now, h := rotationPublishedFixture(t)
			switch fault {
			case "old-schema":
				h.preparation.Schema = "HostApplicationRotationPrepareIntentV1"
			case "unsigned":
				h.preparation.RequestEnvelope = nil
			case "changed-consent":
				h.preparation.Request.Review.Lifecycle.AllowIdle = true
			case "wrong-request":
				h.publication.RequestSHA256 = strings.Repeat("a", 64)
			case "wrong-prepared":
				h.prepared.Prepared.Intent.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "wrong-user":
				h.credentialIntent.User = "foreign-b"
			case "wrong-password-proof":
				h.credentialResult.Proof.WrongPasswordRefused = false
			case "wrong-parent":
				h.publication.Parent += "-other"
			case "wrong-payload":
				h.result.Version.SHA256 = strings.Repeat("a", 64)
			case "same-version":
				h.result.Version = h.publication.PreviousVersion
				h.publication.PayloadSHA256 = h.result.Version.SHA256
			case "foreign-version":
				h.result.Version.Version = strings.Replace(h.result.Version.Version, "/secrets/", "/secrets/foreign-", 1)
			case "version-alias":
				h.result.Version.Version = strings.TrimSuffix(h.result.Version.Version, "2") + "latest"
			case "late-dispatch":
				h.publication.StartedAt = current.request.ValidUntil
			case "future-result":
				h.result.RecordedAt = now.Add(time.Second)
			case "out-of-order":
				h.credentialResult.RecordedAt = h.preparation.RecordedAt.Add(-time.Nanosecond)
			case "expired-current":
				now = current.request.ValidUntil
			}
			writeRotationPublishedFixture(t, root, h)
			name := rotationPreparationNames[5]
			raw, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown-field":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate-field":
				raw = append([]byte(`{"schema":"HostApplicationRotationPublicationResultV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			case "broken-link":
				raw = bytes.Replace(raw, []byte(h.result.IntentSHA256), []byte(strings.Repeat("0", 64)), 1)
			}
			if err := root.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing":
				err = root.Remove(name)
			case "unknown-file":
				err = root.WriteFile("application-rotation.foreign.json", []byte(`{}`), 0600)
			case "mode":
				err = root.Chmod(name, 0644)
			case "symlink":
				err = root.Rename(name, "saved.json")
				if err == nil {
					err = root.Symlink("saved.json", name)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := loadRotationPublishedHistory(root, pin, current, now)
			if fault != "none" {
				if err == nil || got != nil {
					t.Fatal("invalid history accepted")
				}
				return
			}
			if err != nil || got == nil {
				t.Fatal("history refused", err)
			}
			if (*rotationPreparationState)(nil).check(root) == nil {
				t.Fatal("history permitted preparation replay")
			}
			if root.Rename(name, "saved.json") != nil || root.WriteFile(name, raw, 0600) != nil {
				t.Fatal("replace")
			}
			if got.check(root) == nil {
				t.Fatal("same-content inode replacement accepted")
			}
		})
	}
}

func TestApplicationRotationPublishedHistoryAllowsHistoricalConsentOnly(t *testing.T) {
	root, pin, current, now, h := rotationPublishedFixture(t, 70*time.Second)
	// A validated acknowledgement may have arrived after the old request expired.
	h.result.RecordedAt = h.preparation.Request.ValidUntil.Add(time.Second)
	h.result.Version.AddedAt = h.result.RecordedAt
	writeRotationPublishedFixture(t, root, h)
	if now.Before(h.preparation.Request.ValidUntil) {
		t.Fatal("fixture did not expire historical request")
	}
	got, err := loadRotationPublishedHistory(root, pin, current, now)
	if err != nil || got == nil {
		t.Fatal("fresh signed read refused historical consent", err)
	}
	if (*rotationPreparationState)(nil).check(root) == nil {
		t.Fatal("historical consent revived preparation")
	}
	s := &ApplicationRotationCustody{root: root, pin: pin, request: current}
	if report, err := s.ObservePublication(context.Background()); err == nil || report.Schema != "" || !s.failed {
		t.Fatal("saved records supplied missing native authority")
	}
}

func TestApplicationRotationPublishedHistoryRequiresUnchangedLiveUsers(t *testing.T) {
	_, _, _, _, h := rotationPublishedFixture(t)
	pair := ApplicationPairObservation{Profile: h.preparation.Request.Review.Profile, A: h.preparation.Desired.ActiveBefore, B: h.prepared.Prepared.Standby}
	for _, fault := range []string{"none", "active-uuid", "standby-uuid", "standby-authorization", "active-authorization", "duplicate", "missing"} {
		t.Run(fault, func(t *testing.T) {
			p := pair
			switch fault {
			case "active-uuid":
				p.A.UserID = strings.Repeat("a", 32)
			case "standby-uuid":
				p.B.UserID = strings.Repeat("a", 32)
			case "standby-authorization":
				p.B.State = "authorizationLocked"
			case "active-authorization":
				p.A.DocumentSHA256 = strings.Repeat("a", 64)
			}
			pairs := []ApplicationPairObservation{p}
			if fault == "duplicate" {
				pairs = append(pairs, p)
			}
			if fault == "missing" {
				pairs = nil
			}
			if h.matchesPairs(pairs, p.Profile) != (fault == "none") {
				t.Fatal("live user binding", fault)
			}
		})
	}
}

func TestApplicationRotationPublishedHistoryPinsOriginalSecret(t *testing.T) {
	_, _, _, original, _ := rotationReviewFixture(t)
	_, _, _, _, h := rotationPublishedFixture(t)
	// The independent fixtures carry distinct signed history. Explicitly bind the
	// synthetic candidate to this original snapshot before testing single faults.
	h.preparation.Request.Review.Observation.OriginalReceiptSHA256 = original.digest
	h.preparation.Request.Review.Observation.ConfigurationSHA256 = original.desired.SHA256()
	h.publication.PreviousVersion = original.receipt.Profiles[0].Secret
	h.preparation.Desired.ActiveBefore.UserID = original.receipt.Profiles[0].Identity.UserID
	h.prepared.Prepared.Standby.UserID = original.receipt.Profiles[0].Standby.UserID
	if !h.matchesOriginal(original) {
		t.Fatal("original binding fixture")
	}
	h.publication.PreviousVersion.Version += "0"
	if h.matchesOriginal(original) {
		t.Fatal("foreign previous version trusted")
	}
}
