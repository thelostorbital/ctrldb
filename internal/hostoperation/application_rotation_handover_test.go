// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func rotationHandoverFixture(t *testing.T, idle bool) (*SignedBootAuthorization, applicationAccessHistory, ParsedApplicationRotationRequest, applicationRotationRestart, time.Time, func(time.Time) ApplicationRotationPublicationObservation) {
	t.Helper()
	_, proof, _, history, review := rotationReviewFixture(t)
	review.Schema = "ApplicationRotationReviewV2"
	review.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, AllowIdle: idle, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRequestFixture(t, review)), review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	version := history.receipt.Profiles[0].Secret
	version.Key = "app-" + review.Profile
	version.Version = "projects/" + review.Observation.Resources.ProjectNumber + "/secrets/" + strings.Split(review.Secret, "/")[3] + "/versions/2"
	version.AddedAt = review.CreatedAt.Add(time.Second)
	version.SHA256 = strings.Repeat("e", 64)
	start := review.CreatedAt.Add(2 * time.Second)
	value := ApplicationRotationRestartAcknowledgement{"HostApplicationRotationRestartAcknowledgementV1", request.SHA256(), strings.Repeat("a", 64), version, start, start, start.Add(20 * time.Second)}
	raw, _ := json.Marshal(value)
	ack := applicationRotationRestart{value, maintenanceDigest(raw)}
	sample := func(at time.Time) ApplicationRotationPublicationObservation {
		users := review.Observation
		users.Pairs = append([]ApplicationPairObservation(nil), users.Pairs...)
		p := &users.Pairs[0]
		p.A.ObservedAt, p.B.ObservedAt = at.Add(500*time.Millisecond), at.Add(500*time.Millisecond)
		p.B.State = "active"
		p.ConnectionsA.StartedAt, p.ConnectionsA.ObservedAt = at, at
		p.ConnectionsB.StartedAt, p.ConnectionsB.ObservedAt = at, at
		p.ConnectionsB.Idle = 1
		users.ObservedAt, users.ValidUntil = at.Add(time.Second), at.Add(21*time.Second)
		if request.request.ValidUntil.Before(users.ValidUntil) {
			users.ValidUntil = request.request.ValidUntil
		}
		return ApplicationRotationPublicationObservation{"HostApplicationRotationPublicationObservationV1", request.SHA256(), value.PublicationSHA256, history.receipt.Profiles[0].Secret, version, users}
	}
	return proof, history, request, ack, start, sample
}

func TestApplicationRotationHandoverRequiresSeparatedNativeSamples(t *testing.T) {
	for _, fault := range []string{"none", "old-active", "old-idle", "no-new", "allow-idle", "second-old", "second-idle", "read-failure", "wait-failure", "early-wait", "cancel-wait", "changed-publication", "changed-version", "changed-previous", "second-too-early", "duplicate-profile", "wrong-user", "expired-ack", "tampered-ack"} {
		t.Run(fault, func(t *testing.T) {
			proof, history, request, ack, started, sample := rotationHandoverFixture(t, fault == "allow-idle")
			now := started
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "expired-ack" {
				now = ack.value.ValidUntil
			}
			if fault == "tampered-ack" {
				ack.value.PublishedVersion.Etag = `"foreign"`
			}
			reads, waits := 0, 0
			observe := func(context.Context) (ApplicationRotationPublicationObservation, error) {
				reads++
				o := sample(now)
				if fault == "read-failure" {
					return ApplicationRotationPublicationObservation{}, ErrApplicationRotationRequest
				}
				switch fault {
				case "old-active":
					o.Users.Pairs[0].ConnectionsA.Active = 1
				case "old-idle":
					o.Users.Pairs[0].ConnectionsA.Idle = 1
				case "no-new", "allow-idle":
					o.Users.Pairs[0].ConnectionsB.Idle = 0
				case "duplicate-profile":
					o.Users.Pairs = append(o.Users.Pairs, o.Users.Pairs[0])
				case "wrong-user":
					o.Users.Pairs[0].ConnectionsA.User = "foreign"
				}
				if reads == 2 {
					switch fault {
					case "second-old":
						o.Users.Pairs[0].ConnectionsA.Idle = 1
					case "second-idle":
						o.Users.Pairs[0].ConnectionsB.Idle = 0
					case "changed-publication":
						o.PublicationSHA256 = strings.Repeat("f", 64)
					case "changed-version":
						o.PublishedVersion.Version += "0"
					case "changed-previous":
						o.PreviousVersion.Version += "0"
					case "second-too-early":
						o.Users.Pairs[0].ConnectionsA.StartedAt = now.Add(-time.Nanosecond)
					}
				}
				now = o.Users.ObservedAt
				return o, nil
			}
			wait := func(_ context.Context, at time.Time) error {
				waits++
				if fault == "wait-failure" {
					return ErrApplicationRotationRequest
				}
				if fault == "cancel-wait" {
					cancel()
				}
				if at.Sub(now) != 30*time.Second {
					t.Fatal("wait did not start after first completed sample")
				}
				now = at
				if fault == "early-wait" {
					now = at.Add(-time.Nanosecond)
				}
				return nil
			}
			result, err := collectRotationHandover(ctx, request, ack, observe, wait, func() time.Time { return now })
			valid := fault == "none" || fault == "old-active" || fault == "old-idle" || fault == "no-new" || fault == "allow-idle" || fault == "second-old" || fault == "second-idle"
			if (err == nil) != valid {
				t.Fatalf("result: %v", err)
			}
			if !valid {
				if result.Schema != "" {
					t.Fatal("partial success on refusal")
				}
				return
			}
			converged := fault == "none" || fault == "allow-idle"
			if result.Converged != converged {
				t.Fatal("incorrect convergence")
			}
			if !result.MatchesOriginal(request, proof, history.desired, history.receipt, started, now, now) {
				t.Fatal("native result rejected by receiver")
			}
			if fault == "old-active" || fault == "old-idle" || fault == "no-new" {
				if reads != 1 || waits != 0 || result.Second != nil {
					t.Fatal("waited despite ineligible first sample")
				}
			} else if reads != 2 || waits != 1 || result.Second == nil {
				t.Fatal("missing independent second sample")
			}
			if converged && now.Before(result.First.Users.ValidUntil) {
				t.Fatal("fixture did not exercise historical first sample")
			}
		})
	}
}

func TestApplicationRotationHandoverReportRejectsTampering(t *testing.T) {
	proof, history, request, ack, start, sample := rotationHandoverFixture(t, false)
	first := sample(start)
	second := sample(first.Users.ObservedAt.Add(30 * time.Second))
	now := second.Users.ObservedAt
	baseline := ApplicationRotationHandoverObservation{"HostApplicationRotationHandoverObservationV1", ack.value, ack.digest, first, &second, true, now, second.Users.ValidUntil}
	raw, _ := json.Marshal(baseline)
	for _, fault := range []string{"none", "missing-second", "false-convergence", "negative-old", "wrong-new", "foreign-node", "changed-user", "changed-original", "changed-previous", "changed-publication", "early-second", "freshened-first", "extended-result", "expired-result", "future-result", "ack-schema", "ack-request", "ack-expired-at-start", "ack-before-publication", "ack-digest", "ack-version"} {
		t.Run(fault, func(t *testing.T) {
			var o ApplicationRotationHandoverObservation
			if json.Unmarshal(raw, &o) != nil {
				t.Fatal("clone")
			}
			switch fault {
			case "missing-second":
				o.Second = nil
			case "false-convergence":
				o.Converged = false
			case "negative-old":
				o.Second.Users.Pairs[0].ConnectionsA.Idle = -1
			case "wrong-new":
				o.Second.Users.Pairs[0].ConnectionsB.User = "foreign"
			case "foreign-node":
				o.Second.Users.Pairs[0].ConnectionsA.Node = "foreign"
			case "changed-user":
				o.Second.Users.Pairs[0].B.UserID = strings.Repeat("f", 32)
			case "changed-original":
				o.Second.Users.OriginalReceiptSHA256 = strings.Repeat("f", 64)
			case "changed-previous":
				o.Second.PreviousVersion.Version += "0"
			case "changed-publication":
				o.Second.PublicationSHA256 = strings.Repeat("f", 64)
			case "early-second":
				o.Second.Users.Pairs[0].ConnectionsA.StartedAt = first.Users.ObservedAt.Add(30*time.Second - time.Nanosecond)
			case "freshened-first":
				o.First.Users.ValidUntil = now.Add(time.Minute)
			case "extended-result":
				o.ValidUntil = o.ValidUntil.Add(time.Nanosecond)
			case "expired-result":
				o.ValidUntil = now
			case "future-result":
				o.ObservedAt = now.Add(time.Nanosecond)
			case "ack-schema":
				o.Acknowledgement.Schema = "foreign"
			case "ack-request":
				o.Acknowledgement.RequestSHA256 = strings.Repeat("f", 64)
			case "ack-expired-at-start":
				o.Acknowledgement.ValidUntil = start
			case "ack-before-publication":
				o.Acknowledgement.RestartedAt = o.Acknowledgement.PublishedVersion.AddedAt.Add(-time.Nanosecond)
			case "ack-digest":
				o.AcknowledgementSHA256 = strings.Repeat("f", 64)
			case "ack-version":
				o.Acknowledgement.PublishedVersion.Version += "0"
			}
			if strings.HasPrefix(fault, "ack-") && fault != "ack-digest" {
				value, _ := json.Marshal(o.Acknowledgement)
				o.AcknowledgementSHA256 = maintenanceDigest(value)
			}
			if o.MatchesOriginal(request, proof, history.desired, history.receipt, start, now, now) != (fault == "none") {
				t.Fatal("tampered result accepted", fault)
			}
		})
	}
}

func TestApplicationRotationHandoverCannotReconstructCustody(t *testing.T) {
	if _, err := (*ApplicationRotationCustody)(nil).ObserveHandover(context.Background()); err == nil {
		t.Fatal("nil custody accepted")
	}
	s := &ApplicationRotationCustody{restart: &applicationRotationRestart{}}
	if got, err := s.ObserveHandover(context.Background()); err == nil || got.Schema != "" || !s.failed || s.restart != nil {
		t.Fatal("restart testimony supplied native authority")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.waitForHandover(ctx, time.Now().Add(time.Hour)) == nil {
		t.Fatal("wait ignored cancellation")
	}
}
