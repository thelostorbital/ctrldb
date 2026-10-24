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
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type delayedAdmissionAuthority struct {
	exchangeAuthority
	delay time.Duration
	stale bool
}

func (a *delayedAdmissionAuthority) IssueAdmission(ctx context.Context, prepared []byte) ([]byte, []byte, error) {
	var document, signature []byte
	var err error
	if a.stale {
		document, signature, err = a.exchangeAuthority.IssueAdmission(ctx, prepared)
	}
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-time.After(a.delay):
	}
	if a.stale {
		return document, signature, err
	}
	return a.exchangeAuthority.IssueAdmission(ctx, prepared)
}

func TestAdmissionSetupWaitDoesNotExtendAuthority(t *testing.T) {
	for _, name := range []string{"slow-fresh", "stale", "canceled", "request-expired", "setup-timeout"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// synctest starts in 2000; certificate policy requires 2020 or later.
				time.Sleep(time.Until(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
				_, raw, _, _, _ := enrollmentFixture(t)
				var outer SessionEnrollmentInput
				var runner RunnerInput
				if json.Unmarshal(raw, &outer) != nil || json.Unmarshal(outer.RunnerInput, &runner) != nil {
					t.Fatal("fixture")
				}
				public, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(public)
				runner.Request.EscrowControllerKeySHA256 = hex.EncodeToString(sum[:])
				runner.Request.PBMControllerKeySHA256 = hex.EncodeToString(sum[:])
				if name == "request-expired" {
					runner.Request.ExpiresAt = time.Now().UTC().Add(20 * time.Second)
				}
				raw, _ = json.Marshal(runner)
				input, err := ParseRunnerInput(raw, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				prepared, err := input.Prepare(context.Background(), time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = prepared.Close() }()
				request, _ := prepared.Request()
				ca, _ := prepared.CertificatePEM()
				document, _ := json.Marshal(PreparedPublicInitialization{"HostPreparedInitializationV1", request, ca})
				controller, host := net.Pipe()
				defer func() { _ = controller.Close() }()
				defer func() { _ = host.Close() }()
				received := make(chan bool, 1)
				go func() {
					if writeSignedControllerFrame(host, "prepared", document, nil) != nil {
						received <- false
						return
					}
					frame, err := readControllerFrame(host)
					received <- err == nil && frame.Kind == "admission"
					if err == nil {
						ack, _ := json.Marshal(ControllerClaimAcknowledgement{"HostControllerClaimV1", strings.Repeat("a", 64)})
						_ = writeSignedControllerFrame(host, "claimed", ack, nil)
					}
				}()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				authority := &delayedAdmissionAuthority{exchangeAuthority: exchangeAuthority{key: key}, delay: 35 * time.Second, stale: name == "stale"}
				if name == "setup-timeout" {
					authority.delay = 3 * time.Minute
				}
				if name == "canceled" {
					time.AfterFunc(10*time.Second, cancel)
				}
				started := time.Now()
				out, err := input.ExchangeAdmission(ctx, controller, public, authority)
				success := name == "slow-fresh"
				if (err == nil) != success || out.DispatchAttempted != success || (out.continuity != nil) != success || <-received != success {
					t.Fatalf("unexpected admission outcome: success=%v dispatched=%v error=%v", success, out.DispatchAttempted, err)
				}
				if !success && (authority.before != 0 || authority.records != 0) {
					t.Fatal("failed checks reached dispatch or claim recording")
				}
				want := 35 * time.Second
				switch name {
				case "canceled":
					want = 10 * time.Second
				case "request-expired":
					want = 20 * time.Second
				case "setup-timeout":
					want = 2 * time.Minute
				}
				if elapsed := time.Since(started); elapsed != want {
					t.Fatalf("unexpected cancellation bound: %v want %v", elapsed, want)
				}
			})
		})
	}
}

func TestHostAdmissionWaitIsBoundedBeforeClaim(t *testing.T) {
	for _, name := range []string{"slow-peer", "setup-timeout", "canceled"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// synctest starts in 2000; certificate policy requires 2020 or later.
				time.Sleep(time.Until(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
				prepared, _ := preparationFixture(t)
				root, err := os.OpenRoot(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				host, controller := net.Pipe()
				defer func() { _ = controller.Close() }()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					channel, err := prepared.OpenControllerChannel(ctx, host, root, make([]byte, ed25519.PublicKeySize), nil)
					if channel != nil {
						channel.Close()
					}
					done <- err
				}()
				frame, err := readControllerFrame(controller)
				if err != nil || frame.Kind != "prepared" {
					t.Fatal("missing prepared frame", err)
				}
				started := time.Now()
				switch name {
				case "slow-peer":
					time.Sleep(35 * time.Second)
					// Transport must still be open, but invalid authority must never acquire.
					if err := writeSignedControllerFrame(controller, "admission", []byte(`{}`), nil); err != nil {
						t.Fatal("host closed before slow provider checks could finish", err)
					}
				case "canceled":
					time.Sleep(10 * time.Second)
					cancel()
				}
				if err := <-done; err == nil {
					t.Fatal("missing or invalid admission accepted")
				}
				if name == "setup-timeout" && time.Since(started) != 2*time.Minute {
					t.Fatal("host setup wait is not bounded")
				}
				if prepared.acquisitionAttempted {
					t.Fatal("invalid authority attempted native claim")
				}
				entries, err := os.ReadDir(root.Name())
				if err != nil || len(entries) != 0 {
					t.Fatal("failed admission wrote native state", err)
				}
			})
		})
	}
}
