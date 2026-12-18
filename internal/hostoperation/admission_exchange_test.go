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
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type exchangeAuthority struct {
	key                    ed25519.PrivateKey
	fault                  string
	issue, before, records int
	cancel                 context.CancelFunc
}

func (a *exchangeAuthority) IssueAdmission(_ context.Context, prepared []byte) ([]byte, []byte, error) {
	a.issue++
	if a.fault == "denied" {
		return nil, nil, errors.New("private-provider-error-must-not-escape")
	}
	var p PreparedPublicInitialization
	if json.Unmarshal(prepared, &p) != nil {
		return nil, nil, errPreparation
	}
	now := time.Now().UTC()
	admission := InitializationAdmission{"HostInitializationAdmissionV1", p.Request, strings.Repeat("e", 64), now, now.Add(20 * time.Second)}
	if a.fault == "wrong-admission" {
		admission.Request.InstanceID = "98765"
	}
	raw, _ := json.Marshal(admission)
	signature := ed25519.Sign(a.key, raw)
	if a.fault == "bad-signature" {
		signature[0] ^= 1
	}
	return raw, signature, nil
}
func (a *exchangeAuthority) BeforeDispatch(_ context.Context, prepared, document, signature []byte) error {
	a.before++
	if a.fault == "intent-failed" {
		return errors.New("not persisted")
	}
	if a.fault == "cancel-intent" {
		a.cancel()
	}
	// The exchange must retain its own bytes, not these callback-owned copies.
	for _, data := range [][]byte{prepared, document, signature} {
		data[0] ^= 1
	}
	return nil
}
func (a *exchangeAuthority) RecordClaim(_ context.Context, _ ControllerClaimAcknowledgement) error {
	a.records++
	if a.fault == "result-failed" {
		return errors.New("result not persisted")
	}
	return nil
}
func TestAdmissionExchangeBindsPreparedRequestAndPreservesAmbiguity(t *testing.T) {
	_, raw, _, _, _ := enrollmentFixture(t)
	var outer SessionEnrollmentInput
	var runner RunnerInput
	if json.Unmarshal(raw, &outer) != nil || json.Unmarshal(outer.RunnerInput, &runner) != nil {
		t.Fatal("fixture")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	pin := hex.EncodeToString(sum[:])
	runner.Request.EscrowControllerKeySHA256 = pin
	runner.Request.PBMControllerKeySHA256 = pin
	runnerRaw, _ := json.Marshal(runner)
	input, err := ParseRunnerInput(runnerRaw, time.Now().UTC())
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
	p := PreparedPublicInitialization{"HostPreparedInitializationV1", request, ca}
	document, _ := json.Marshal(p)
	for _, fault := range []string{"valid", "wrong-key", "canceled", "wrong-prepared", "signed-prepared", "denied", "wrong-admission", "bad-signature", "intent-failed", "cancel-intent", "lost-claim", "wrong-claim", "duplicate-claim", "result-failed", "partial-prepared"} {
		t.Run(fault, func(t *testing.T) {
			controller, server := net.Pipe()
			defer func() { _ = controller.Close(); _ = server.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			authority := &exchangeAuthority{key: key, fault: fault, cancel: cancel}
			received := make(chan ControllerFrame, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				_ = server.SetDeadline(time.Now().Add(5 * time.Second))
				frame := ControllerFrame{Kind: "prepared", Document: bytes.Clone(document)}
				if fault == "wrong-prepared" {
					frame.Document = []byte(`{}`)
				}
				if fault == "signed-prepared" {
					frame.Signature = []byte("unexpected")
				}
				if fault == "partial-prepared" {
					_, _ = server.Write([]byte{0, 0, 0, 100, '{'})
					cancel()
					return
				}
				if writeSignedControllerFrame(server, frame.Kind, frame.Document, frame.Signature) != nil {
					return
				}
				admission, err := readControllerFrame(server)
				if err != nil {
					return
				}
				received <- admission
				if fault == "lost-claim" {
					_ = server.Close()
					return
				}
				acknowledgement := ControllerClaimAcknowledgement{"HostControllerClaimV1", strings.Repeat("a", 64)}
				if fault == "wrong-claim" {
					acknowledgement.Schema = "wrong"
				}
				data, _ := json.Marshal(acknowledgement)
				if fault == "duplicate-claim" {
					data = append([]byte(`{"schema":"HostControllerClaimV1",`), data[1:]...)
				}
				_ = writeSignedControllerFrame(server, "claimed", data, nil)
			}()
			trusted := bytes.Clone(pub)
			if fault == "wrong-key" {
				trusted[0] ^= 1
			}
			if fault == "canceled" {
				cancel()
			}
			out, err := input.ExchangeAdmission(ctx, controller, trusted, authority)
			if (err == nil) != (fault == "valid") {
				t.Fatal("unexpected exchange result", err)
			}
			stages := map[string]string{
				"wrong-key": "validate-input", "canceled": "validate-input",
				"wrong-prepared": "verify-prepared", "signed-prepared": "read-prepared",
				"partial-prepared": "read-prepared", "denied": "issue-admission",
				"wrong-admission": "verify-admission", "bad-signature": "verify-admission",
				"intent-failed": "record-dispatch", "cancel-intent": "revalidate-dispatch",
				"lost-claim": "read-claim", "wrong-claim": "verify-claim",
				"duplicate-claim": "verify-claim", "result-failed": "record-claim",
			}
			if fault != "valid" {
				want := errControllerChannel.Error() + " (admission stage: " + stages[fault] + ")"
				if !errors.Is(err, errControllerChannel) || err.Error() != want {
					t.Fatalf("failure must expose only its fixed stage: %v", err)
				}
			}
			if (out.continuity != nil) != (fault == "valid") {
				t.Fatal("continuity handle issued without successful admission")
			}
			dispatched := fault == "valid" || fault == "lost-claim" || fault == "wrong-claim" || fault == "duplicate-claim" || fault == "result-failed"
			if out.DispatchAttempted != dispatched {
				t.Fatal("dispatch ambiguity lost")
			}
			acknowledged := fault == "valid" || fault == "result-failed"
			if (out.Acknowledgement != nil) != acknowledged || (authority.records == 1) != acknowledged {
				t.Fatal("acknowledgement lost or invented")
			}
			if dispatched {
				admission := <-received
				checked, verifyErr := VerifyAdmission(pub, admission.Document, admission.Signature, time.Now().UTC())
				if verifyErr != nil || !checked.matches(request, time.Now().UTC()) {
					t.Fatal("dispatch changed after recording")
				}
			} else {
				select {
				case <-received:
					t.Fatal("unapproved admission dispatched")
				default:
				}
			}
			if fault == "valid" {
				// Successful handshake must preserve the stream for ownership refreshes.
				done := make(chan error, 1)
				go func() { _, e := server.Write([]byte("x")); done <- e }()
				_ = controller.SetReadDeadline(time.Now().Add(time.Second))
				var b [1]byte
				if _, e := controller.Read(b[:]); e != nil || b[0] != 'x' {
					t.Fatal("successful stream closed", e)
				}
				if e := <-done; e != nil {
					t.Fatal(e)
				}
			}
			_ = controller.Close()
			_ = server.Close()
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("exchange fixture leaked")
			}
		})
	}
}
