// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestApplicationRotationLifecyclePreparationPublicationOrdering(t *testing.T) {
	for _, fault := range []string{"none", "read-only", "skip-evidence", "skip-prepare", "prepare-payload", "publish-payload", "refresh-prepared", "recovery-prepared", "prepare-replay", "publish-replay", "prepare-after-publication", "native-custody"} {
		t.Run(fault, func(t *testing.T) {
			p, key := rotationProtocolFixture(t, func(r *ApplicationRotationReview) {
				r.Schema = "ApplicationRotationReviewV2"
				r.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
			})
			p.lifecycle = fault != "read-only"
			writes := 0
			// Wire ordering only: native success requires enrolled custody.
			p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) {
				if c.Kind == "prepare" || c.Kind == "publish" {
					writes++
					if fault == "native-custody" {
						return p.executeHost(ctx, nil, "", c)
					}
				}
				return nil, nil
			}
			send := func(kind string, payload []byte) error {
				c := rotationCommand(p, kind)
				c.Payload = payload
				_, err := p.dispatch(context.Background(), signRotationCommand(t, key, c))
				return err
			}
			if send("begin", nil) != nil || send("recovery", nil) != nil {
				t.Fatal("setup")
			}
			if fault != "skip-evidence" && send("controller-evidence", []byte("{}")) != nil {
				t.Fatal("evidence")
			}
			kind, payload, expected := "prepare", []byte(nil), 0
			switch fault {
			case "skip-prepare":
				kind = "publish"
			case "prepare-payload":
				payload = []byte("{}")
			case "native-custody":
				expected = 1
			}
			err := send(kind, payload)
			if fault == "read-only" || fault == "skip-evidence" || fault == "skip-prepare" || fault == "prepare-payload" || fault == "native-custody" {
				if err == nil || writes != expected || !p.failed {
					t.Fatal("unauthorized preparation dispatched")
				}
				return
			}
			if err != nil || p.stage != 8 || writes != 1 {
				t.Fatal("preparation", err)
			}
			kind, payload = "publish", nil
			switch fault {
			case "publish-payload":
				payload = []byte("{}")
			case "refresh-prepared":
				kind, payload = "refresh", p.signed
			case "recovery-prepared":
				kind = "recovery"
			case "prepare-replay":
				kind = "prepare"
			}
			err = send(kind, payload)
			if fault == "publish-payload" || fault == "refresh-prepared" || fault == "recovery-prepared" || fault == "prepare-replay" {
				if err == nil || writes != 1 || !p.failed {
					t.Fatal("prepared custody reset or replayed")
				}
				return
			}
			if err != nil || writes != 2 || p.stage != 1 {
				t.Fatal("publication", err)
			}
			if fault == "publish-replay" {
				if send("publish", nil) == nil || writes != 2 {
					t.Fatal("publication replay")
				}
			} else if fault == "prepare-after-publication" {
				if send("recovery", nil) != nil || send("controller-evidence", []byte("{}")) != nil {
					t.Fatal("new evidence")
				}
				if send("prepare", nil) == nil || writes != 2 {
					t.Fatal("preparation consumption reset")
				}
			} else if send("publication", nil) != nil || send("finish", nil) != nil {
				t.Fatal("post-publication inspection/closure")
			}
		})
	}
}

func TestApplicationRotationLifecycleRequiresDistinctAdmission(t *testing.T) {
	p, _ := rotationProtocolFixture(t)
	if next, err := newApplicationRotationProtocolMode(p.root, nil, "", p.pin, p.signed, time.Now().UTC(), true); err == nil || next != nil {
		t.Fatal("preparation-only consent admitted to lifecycle route")
	}
	for stage := -1; stage <= 8; stage++ {
		if ApplicationRotationCommandAllowed(stage, "retire-now") || ApplicationRotationLifecycleCommandAllowed(stage, "retire-now") != (stage == 5) {
			t.Fatal("immediate retirement admission", stage)
		}
		if ApplicationRotationCommandAllowed(stage, "schedule-grace") || ApplicationRotationLifecycleCommandAllowed(stage, "schedule-grace") != (stage == 6) {
			t.Fatal("scheduling admission", stage)
		}
	}
	for _, kind := range []string{"begin", "refresh", "revalidate", "recovery", "publication", "handover", "grace-delegation", "retirement-evidence", "schedule-grace", "finish"} {
		if ApplicationRotationLifecycleCommandAllowed(7, kind) != (kind == "finish") {
			t.Fatal("completed schedule allowed another phase", kind)
		}
	}
}

func TestApplicationRotationLifecycleSchedulesOnlyAfterAdmission(t *testing.T) {
	for _, fault := range []string{"none", "read-only", "skip-grant", "payload", "replay", "phase-reset", "foreign-chain", "oversized-result", "native-custody"} {
		t.Run(fault, func(t *testing.T) {
			readOnly, key := rotationProtocolFixture(t, func(r *ApplicationRotationReview) {
				r.Schema = "ApplicationRotationReviewV2"
				r.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
			})
			p := readOnly
			if fault != "read-only" {
				var err error
				p, err = newApplicationRotationProtocolMode(readOnly.root, nil, "", readOnly.pin, readOnly.signed, time.Now().UTC(), true)
				if err != nil || p.challenge.Schema != "HostApplicationRotationLifecycleChallengeV1" || p.previous == readOnly.previous {
					t.Fatal("distinct lifecycle challenge", err)
				}
				defer p.close()
			}
			mutations := 0
			// Only wire policy is substituted here. Positive native execution
			// requires real enrolled custody and is not claimed by this test.
			p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) {
				if c.Kind == "schedule-grace" {
					mutations++
					if fault == "native-custody" {
						return p.executeHost(ctx, nil, "", c)
					}
					if fault == "oversized-result" {
						return strings.Repeat("x", ApplicationRotationReceiptLimit(c.Kind)+1), nil
					}
				}
				return nil, nil
			}
			send := func(kind string, payload []byte) error {
				c := rotationCommand(p, kind)
				c.Payload = payload
				if fault == "foreign-chain" && kind == "schedule-grace" {
					c.PreviousSHA256 = readOnly.previous
				}
				_, err := p.dispatch(context.Background(), signRotationCommand(t, key, c))
				return err
			}
			if send("begin", nil) != nil || send("recovery", nil) != nil || send("retirement-evidence", []byte("{}")) != nil {
				t.Fatal("preparation")
			}
			if fault != "skip-grant" && send("grace-delegation", []byte("{}")) != nil {
				t.Fatal("grant admission")
			}
			var payload []byte
			if fault == "payload" {
				payload = []byte("{}")
			}
			err := send("schedule-grace", payload)
			want := fault == "none" || fault == "replay" || fault == "phase-reset"
			if (err == nil) != want {
				t.Fatal("scheduling decision", err)
			}
			if !want {
				expected := 0
				if fault == "oversized-result" || fault == "native-custody" {
					expected = 1
				}
				if mutations != expected || !p.failed || send("schedule-grace", nil) == nil || mutations != expected {
					t.Fatal("refusal dispatched or retried mutation")
				}
				return
			}
			if p.stage != 7 || mutations != 1 {
				t.Fatal("completed schedule state")
			}
			if fault != "none" {
				kind := "schedule-grace"
				if fault == "phase-reset" {
					kind = "recovery"
				}
				if send(kind, nil) == nil || mutations != 1 {
					t.Fatal("completed scheduling reused")
				}
			} else if send("finish", nil) != nil || !p.failed {
				t.Fatal("signed closure")
			}
		})
	}
}

func TestApplicationRotationLifecycleRetiresOnlyAfterAdmission(t *testing.T) {
	for _, fault := range []string{"none", "read-only", "skip-evidence", "payload", "replay", "phase-reset", "foreign-chain", "oversized-result", "native-custody", "grace-policy", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			readOnly, key := rotationProtocolFixture(t, func(r *ApplicationRotationReview) {
				r.Schema = "ApplicationRotationReviewV2"
				r.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
				if fault == "grace-policy" {
					r.Lifecycle.RetirementMode, r.Lifecycle.GraceHours = "after-grace", 24
				}
			})
			p := readOnly
			if fault != "read-only" {
				var err error
				p, err = newApplicationRotationProtocolMode(readOnly.root, nil, "", readOnly.pin, readOnly.signed, time.Now().UTC(), true)
				if err != nil || p.challenge.Schema != "HostApplicationRotationLifecycleChallengeV1" || p.previous == readOnly.previous {
					t.Fatal("distinct lifecycle challenge", err)
				}
				defer p.close()
			}
			mutations := 0
			// Only wire policy is substituted here. Positive native execution
			// requires real enrolled custody and is not claimed by this test.
			p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) {
				if c.Kind == "retire-now" {
					mutations++
					if fault == "native-custody" {
						return p.executeHost(ctx, nil, "", c)
					}
					if fault == "oversized-result" {
						return strings.Repeat("x", ApplicationRotationReceiptLimit(c.Kind)+1), nil
					}
				}
				return nil, nil
			}
			send := func(kind string, payload []byte) error {
				c := rotationCommand(p, kind)
				c.Payload = payload
				if fault == "foreign-chain" && kind == "retire-now" {
					c.PreviousSHA256 = readOnly.previous
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" && kind == "retire-now" {
					cancel()
				}
				_, err := p.dispatch(ctx, signRotationCommand(t, key, c))
				return err
			}
			if send("begin", nil) != nil || send("recovery", nil) != nil {
				t.Fatal("preparation")
			}
			if fault != "skip-evidence" && send("retirement-evidence", []byte("{}")) != nil {
				t.Fatal("evidence admission")
			}
			var payload []byte
			if fault == "payload" {
				payload = []byte("{}")
			}
			err := send("retire-now", payload)
			want := fault == "none" || fault == "replay" || fault == "phase-reset"
			if (err == nil) != want {
				t.Fatal("scheduling decision", err)
			}
			if !want {
				expected := 0
				if fault == "oversized-result" || fault == "native-custody" {
					expected = 1
				}
				if mutations != expected || !p.failed || send("retire-now", nil) == nil || mutations != expected {
					t.Fatal("refusal dispatched or retried mutation")
				}
				return
			}
			if p.stage != 7 || mutations != 1 {
				t.Fatal("completed schedule state")
			}
			if fault != "none" {
				kind := "retire-now"
				if fault == "phase-reset" {
					kind = "recovery"
				}
				if send(kind, nil) == nil || mutations != 1 {
					t.Fatal("completed scheduling reused")
				}
			} else if send("finish", nil) != nil || !p.failed {
				t.Fatal("signed closure")
			}
		})
	}
}
