// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestApplicationRotationLifecyclePreparationPublicationTransport(t *testing.T) {
	for _, fault := range []string{"none", "read-only", "refresh-prepared", "prepare-replay", "publish-replay", "prepare-after-publication", "lost preparation reply", "lost publication reply", "invalid-preparation", "invalid-publication"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key, func(r *hostoperation.ApplicationRotationReview) {
				r.Schema = "ApplicationRotationReviewV2"
				r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
			})
			conn, access, peer := rotationSSHFixture(t, grant, key, fault)
			open := OpenApplicationRotationLifecycle
			if fault == "read-only" {
				open = OpenApplicationRotation
			}
			session, err := open(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			send := func(kind string, payload []byte) error {
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					return err
				}
				raw := signRotationTransportCommand(t, key, command)
				if kind == "finish" {
					return session.Finish(context.Background(), raw)
				}
				_, err = session.Exchange(context.Background(), raw, func(ctx context.Context, result hostoperation.ApplicationRotationCommandResult) error {
					if fault == "invalid-preparation" && kind == "prepare" || fault == "invalid-publication" && kind == "publish" {
						return errApplicationRotation
					}
					return validateRotationFixture(ctx, result)
				})
				return err
			}
			if send("begin", nil) != nil || send("recovery", nil) != nil || send("controller-evidence", []byte("{}")) != nil {
				t.Fatal("setup")
			}
			err = send("prepare", nil)
			if fault == "read-only" || fault == "lost preparation reply" || fault == "invalid-preparation" {
				calls := int32(4)
				if fault == "read-only" {
					calls = 3
				}
				if err == nil || peer.calls.Load() != calls || send("prepare", nil) == nil || peer.calls.Load() != calls {
					t.Fatal("preparation refusal/retry")
				}
				return
			}
			if err != nil {
				t.Fatal("prepare", err)
			}
			if fault == "refresh-prepared" || fault == "prepare-replay" {
				kind, payload := "prepare", []byte(nil)
				if fault == "refresh-prepared" {
					kind, payload = "refresh", signed
				}
				if send(kind, payload) == nil || peer.calls.Load() != 4 {
					t.Fatal("prepared session reset")
				}
				return
			}
			err = send("publish", nil)
			if fault == "lost publication reply" || fault == "invalid-publication" {
				if err == nil || peer.calls.Load() != 5 || send("publish", nil) == nil || peer.calls.Load() != 5 {
					t.Fatal("publication refusal/retry")
				}
				return
			}
			if err != nil {
				t.Fatal("publish", err)
			}
			if fault == "publish-replay" {
				if send("publish", nil) == nil || peer.calls.Load() != 5 {
					t.Fatal("publication replay")
				}
			} else if fault == "prepare-after-publication" {
				if send("recovery", nil) != nil || send("controller-evidence", []byte("{}")) != nil {
					t.Fatal("fresh evidence")
				}
				if send("prepare", nil) == nil || peer.calls.Load() != 7 {
					t.Fatal("preparation consumption reset")
				}
			} else if send("publication", nil) != nil || send("finish", nil) != nil || peer.calls.Load() != 7 {
				t.Fatal("inspection/closure")
			}
		})
	}
}

func TestApplicationRotationLifecycleSSHRouteIsolation(t *testing.T) {
	for _, fault := range []string{"none", "v1", "read-only", "lifecycle as read-only", "read-only as lifecycle", "replay", "phase-reset", "payload", "invalid-result", "lost scheduling reply"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key, func(r *hostoperation.ApplicationRotationReview) {
				if fault != "v1" {
					r.Schema = "ApplicationRotationReviewV2"
					r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 30, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
				}
			})
			conn, access, peer := rotationSSHFixture(t, grant, key, fault)
			open := OpenApplicationRotationLifecycle
			if fault == "read-only" || fault == "read-only as lifecycle" {
				open = OpenApplicationRotation
			}
			session, err := open(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if fault == "v1" || fault == "lifecycle as read-only" || fault == "read-only as lifecycle" {
				if err == nil || session != nil || peer.calls.Load() != 0 || fault == "v1" && peer.requests.Load() != 0 {
					t.Fatal("wrong route or preparation-only approval admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			name, schema := "run-application-rotation-lifecycle-session", "HostApplicationRotationLifecycleChallengeV1"
			if fault == "read-only" {
				name, schema = "run-application-rotation-session", "HostApplicationRotationChallengeV1"
			}
			if command := <-peer.command; !strings.HasSuffix(command, "/ctrldb-agent "+name+" --stack "+access.Stack+" --session-key-sha256 "+access.SessionKeySHA256) || challenge.Schema != schema {
				t.Fatal("wrong explicit route")
			}
			send := func(kind string, payload []byte) error {
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					return err
				}
				raw := signRotationTransportCommand(t, key, command)
				if kind == "finish" {
					return session.Finish(context.Background(), raw)
				}
				_, err = session.Exchange(context.Background(), raw, func(ctx context.Context, r hostoperation.ApplicationRotationCommandResult) error {
					if fault == "invalid-result" && kind == "schedule-grace" {
						return errApplicationRotation
					}
					return validateRotationFixture(ctx, r)
				})
				return err
			}
			for _, kind := range []string{"begin", "recovery", "retirement-evidence", "grace-delegation"} {
				var payload []byte
				if kind == "retirement-evidence" || kind == "grace-delegation" {
					payload = []byte("{}")
				}
				if send(kind, payload) != nil {
					t.Fatal("setup", kind)
				}
			}
			var payload []byte
			if fault == "payload" {
				payload = []byte("{}")
			}
			err = send("schedule-grace", payload)
			want := fault == "none" || fault == "replay" || fault == "phase-reset"
			if (err == nil) != want {
				t.Fatal("schedule transport decision", err)
			}
			if !want {
				calls := int32(4)
				if fault == "invalid-result" || fault == "lost scheduling reply" {
					calls++
				}
				if peer.calls.Load() != calls || send("schedule-grace", nil) == nil || peer.calls.Load() != calls {
					t.Fatal("refused scheduling sent or retried")
				}
				return
			}
			if fault != "none" {
				kind := "schedule-grace"
				if fault == "phase-reset" {
					kind = "recovery"
				}
				if send(kind, nil) == nil || peer.calls.Load() != 5 {
					t.Fatal("terminal schedule reused")
				}
			} else if send("finish", nil) != nil || peer.calls.Load() != 6 {
				t.Fatal("lifecycle signed closure")
			}
		})
	}
}
