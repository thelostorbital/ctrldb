// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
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
)

func graceDelegationFixture(t *testing.T) (ParsedApplicationRotationRequest, ApplicationRotationHandoverObservation, ApplicationRotationRetirementEvidence, time.Time) {
	t.Helper()
	old, _, _, _, evidence, report, now := rotationRetirementEvidenceFixture(t)
	value := old.request
	value.Review.Lifecycle.RetirementMode = "after-grace"
	value.Review.Lifecycle.GraceHours = 24
	value = rotationRequestFixture(t, value.Review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, value), now)
	if err != nil {
		t.Fatal(err)
	}
	report.Second.RequestSHA256 = request.SHA256()
	report.Second.Users.Pairs = append(report.Second.Users.Pairs, request.request.Review.Observation.Pairs...)
	for i := range report.Second.Users.Pairs {
		report.Second.Users.Pairs[i].A.State = "active"
		report.Second.Users.Pairs[i].B.State = "active"
	}
	evidence.RequestSHA256 = request.SHA256()
	evidence.HandoverSHA256 = report.SHA256()
	return request, report, evidence, now
}

func TestApplicationGraceDelegationBindsReviewedFutureScope(t *testing.T) {
	for _, fault := range []string{"none", "lock-now", "hours", "preparation-only", "unconverged", "no-second", "request", "handover", "publication", "version", "future-evidence", "expired", "long-window", "missing-pairs", "profile", "old-uuid", "new-uuid", "same-uuid", "old-owner", "new-owner", "old-locked", "new-locked", "wrong-user", "expired-request"} {
		t.Run(fault, func(t *testing.T) {
			request, report, evidence, now := graceDelegationFixture(t)
			switch fault {
			case "lock-now":
				request.request.Review.Lifecycle.RetirementMode = "lock-now"
				request.request.Review.Lifecycle.GraceHours = 0
			case "hours":
				request.request.Review.Lifecycle.GraceHours = 1
			case "preparation-only":
				request.request.Review.Schema = "ApplicationRotationReviewV1"
			case "unconverged":
				report.Converged = false
			case "no-second":
				report.Second = nil
			case "request":
				evidence.RequestSHA256 = strings.Repeat("f", 64)
			case "handover":
				evidence.HandoverSHA256 = strings.Repeat("f", 64)
			case "publication":
				evidence.PublicationSHA256 = strings.Repeat("f", 64)
			case "version":
				evidence.PublishedVersion.Version += "0"
			case "future-evidence":
				evidence.IssuedAt = now.Add(time.Second)
			case "expired":
				evidence.ValidUntil = now
			case "long-window":
				evidence.ValidUntil = evidence.IssuedAt.Add(time.Minute)
			case "missing-pairs":
				report.Second.Users.Pairs = nil
			case "profile":
				report.Second.Users.Pairs[0].Profile = "foreign"
			case "old-uuid":
				report.Second.Users.Pairs[0].A.UserID = strings.Repeat("f", 32)
			case "new-uuid":
				report.Second.Users.Pairs[0].B.UserID = strings.Repeat("f", 32)
			case "same-uuid":
				report.Second.Users.Pairs[0].B.UserID = report.Second.Users.Pairs[0].A.UserID
			case "old-owner":
				report.Second.Users.Pairs[0].A.OperationID = "op-other"
			case "new-owner":
				report.Second.Users.Pairs[0].B.OperationID = "op-other"
			case "old-locked":
				report.Second.Users.Pairs[0].A.State = "authorizationLocked"
			case "new-locked":
				report.Second.Users.Pairs[0].B.State = "authorizationLocked"
			case "wrong-user":
				report.Second.Users.Pairs[0].A.User = "other-a"
			case "expired-request":
				now = request.request.ValidUntil
			}
			if fault != "handover" {
				evidence.HandoverSHA256 = report.SHA256()
			}
			v, err := DraftApplicationGraceDelegation(request, report, evidence, now)
			if fault != "none" {
				if err == nil || v != (ApplicationGraceDelegation{}) {
					t.Fatal("unbound future scope", fault)
				}
				return
			}
			if err != nil || !v.AfterInteractiveExpiry || v.GraceHours != 24 || v.RecentUseSeconds != 300 || v.EndCondition != "slot-locked-or-retirement-metadata-changed" || v.OldUser != request.request.Review.ActiveUser || v.NewUser != request.request.Review.StandbyUser || v.AuthorizationSHA256 != request.request.Review.Observation.AuthorizationSHA256 || v.ScheduleBefore != evidence.ValidUntil || v.IssuedAt != now {
				t.Fatal("wrong delegation", err)
			}
		})
	}
}

func TestApplicationGraceDelegationRequiresPinnedDistinctSignature(t *testing.T) {
	request, report, evidence, now := graceDelegationFixture(t)
	v, err := DraftApplicationGraceDelegation(request, report, evidence, now)
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile("controller-session.pub", public, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	for _, fault := range []string{"none", "signature", "wrong-domain", "wrong-pin", "unknown-outer", "unknown-inner", "duplicate-inner", "whitespace", "schema", "oversized"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := json.Marshal(v)
			if fault == "unknown-inner" {
				raw = append(raw[:len(raw)-1], []byte(`,"foreign":true}`)...)
			}
			if fault == "duplicate-inner" {
				raw = append(raw[:len(raw)-1], []byte(`,"graceHours":24}`)...)
			}
			domain := ApplicationGraceDelegationSigningBytes(raw)
			if fault == "wrong-domain" {
				domain = ApplicationRotationRetirementEvidenceSigningBytes(raw)
			}
			e := ApplicationGraceDelegationEnvelope{"HostApplicationGraceDelegationEnvelopeV1", raw, ed25519.Sign(key, domain)}
			if fault == "signature" {
				e.Signature[0] ^= 1
			}
			if fault == "schema" {
				e.Schema = "future"
			}
			encoded, _ := json.Marshal(e)
			candidatePin := pin
			if fault == "wrong-pin" {
				candidatePin = strings.Repeat("f", 64)
			}
			if fault == "unknown-outer" {
				encoded = append(encoded[:len(encoded)-1], []byte(`,"foreign":true}`)...)
			}
			if fault == "whitespace" {
				encoded = append(encoded, '\n')
			}
			if fault == "oversized" {
				encoded = make([]byte, MaxApplicationGraceDelegationBytes+1)
			}
			got, err := verifyApplicationGraceDelegation(root, candidatePin, encoded)
			if fault != "none" {
				if err == nil || got.digest != "" || got.signed != nil {
					t.Fatal("unverified grant", fault)
				}
				return
			}
			if err != nil || got.value != v || got.digest != maintenanceDigest(raw) {
				t.Fatal("valid grant refused", err)
			}
			encoded[0] ^= 1
			if _, err := verifyApplicationGraceDelegation(root, pin, got.signed); err != nil {
				t.Fatal("retained envelope aliases input")
			}
		})
	}
}

func TestApplicationGraceDelegationCannotAdmitWithoutNativeCustody(t *testing.T) {
	for _, s := range []*ApplicationRotationCustody{nil, {}} {
		if err := s.AcceptGraceDelegation(context.Background(), []byte(`{}`)); err == nil {
			t.Fatal("missing custody accepted")
		}
	}
	s := &ApplicationRotationCustody{graceDelegation: &applicationGraceDelegation{}}
	s.clearRecoveryEvidence()
	if s.graceDelegation != nil {
		t.Fatal("renewal retained old grant")
	}
}

func TestApplicationGraceAdmissionRequiresAndClosesReadiness(t *testing.T) {
	for _, session := range []*ApplicationRotationCustody{nil, {graceDelegation: &applicationGraceDelegation{}}, {graceDirectories: &graceWorkerDirectories{}}} {
		if session.checkGraceReadiness(context.Background()) == nil {
			t.Fatal("partial readiness accepted")
		}
	}
	root, _, _ := graceHistoryFixture(t)
	if prepareGraceWorkerDirectories(root) != nil {
		t.Fatal("prepare")
	}
	dirs, err := openGraceWorkerDirectories(root)
	if err != nil {
		t.Fatal(err)
	}
	s := &ApplicationRotationCustody{root: root, graceDelegation: &applicationGraceDelegation{}, graceDirectories: dirs}
	if s.checkGraceReadiness(context.Background()) == nil {
		t.Fatal("directories substituted for native timer readiness")
	}
	s.clearGraceAdmission()
	if s.graceDelegation != nil || s.graceDirectories != nil || s.graceReadiness != nil {
		t.Fatal("admission retained")
	}
	if _, err := dirs.parent.Stat("."); err == nil {
		t.Fatal("directory custody leaked")
	}
	s.clearGraceAdmission()
}
