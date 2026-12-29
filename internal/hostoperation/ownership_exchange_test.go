// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type ownershipExchangeAuthority struct {
	key                                ed25519.PrivateKey
	fault                              string
	cancel                             context.CancelFunc
	disconnect                         func()
	durable                            bool
	issueCancelled                     bool
	issued, before, recorded, observed int
}

func (a *ownershipExchangeAuthority) IssueOwnership(ctx context.Context, claim, origin string, sequence uint64) ([]byte, []byte, error) {
	a.issued++
	if a.fault == "denied" {
		return nil, nil, errors.New("ownership lost")
	}
	if a.fault == "stalled" {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	if a.fault == "session-ends-during-issue" {
		// The session ends while the issue's provider reads are in flight.
		a.cancel()
		a.issueCancelled = ctx.Err() != nil
	}
	now := time.Now().UTC()
	p := ControllerOwnershipProof{"HostControllerOwnershipV1", claim, origin, strings.Repeat("f", 64), sequence, now, now.Add(2 * time.Second)}
	if a.fault == "wrong-origin" {
		p.AdmissionOwnershipSHA256 = strings.Repeat("0", 64)
	}
	if a.fault == "wrong-sequence" {
		p.Sequence++
	}
	document, _ := json.Marshal(p)
	signature := ed25519.Sign(a.key, document)
	if a.fault == "bad-signature" {
		signature[0] ^= 1
	}
	return document, signature, nil
}
func (a *ownershipExchangeAuthority) BeforeOwnership(_ context.Context, document, signature []byte) error {
	a.before++
	if a.fault == "intent-failed" {
		return errors.New("no durable intent")
	}
	// Dispatch must use its detached original bytes.
	document[0] ^= 1
	signature[0] ^= 1
	return nil
}
func (a *ownershipExchangeAuthority) RecordOwnership(ctx context.Context, _ ControllerOwnershipAcknowledgement) error {
	a.recorded++
	if a.fault == "ack-then-disconnect" {
		// The host disconnects right after acknowledging; the record of the
		// acknowledged proof must still complete.
		a.disconnect()
		time.Sleep(300 * time.Millisecond)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		a.durable = true
		return nil
	}
	if a.fault == "stalled-result" {
		<-ctx.Done()
		return ctx.Err()
	}
	if a.fault == "result-failed" {
		return errors.New("no durable result")
	}
	if a.recorded == 2 {
		a.cancel()
	}
	return nil
}
func (a *ownershipExchangeAuthority) ObserveHostFrame(_ context.Context, _ ControllerFrame) error {
	a.observed++
	return nil
}
func TestOwnershipExchangeRefreshesNativeClaimAndNeverResumes(t *testing.T) {
	for _, fault := range []string{"valid", "denied", "wrong-origin", "wrong-sequence", "bad-signature", "intent-failed", "result-failed", "stalled-result", "ack-then-disconnect", "stalled", "expired", "session-ends-during-issue"} {
		t.Run(fault, func(t *testing.T) {
			claim, key := controllerClaimFixture(t)
			server, client := net.Pipe()
			parent, closeHost := context.WithCancel(context.Background())
			defer closeHost()
			channel := &ControllerChannel{ctx: parent, cancel: closeHost, conn: server, claim: claim, done: make(chan struct{})}
			go channel.receiveRefreshes()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			a := &ownershipExchangeAuthority{key: key, fault: fault, cancel: cancel, disconnect: channel.Close}
			admission := InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: claim.record.Request, OwnershipSHA256: claim.controller.origin, ObservedAt: claim.controller.observedAt, ValidUntil: claim.controller.until}
			if fault == "stalled" {
				admission.ValidUntil = time.Now().UTC().Add(100 * time.Millisecond)
			}
			if fault == "expired" {
				admission.ValidUntil = time.Now().UTC().Add(-time.Second)
			}
			continuity := &controllerContinuity{stream: client, key: key.Public().(ed25519.PublicKey), admission: admission, claim: claim.Digest()}
			out := AdmissionExchangeOutcome{continuity: continuity}
			started := time.Now()
			err := out.MaintainOwnership(ctx, a)
			if err == nil {
				t.Fatal("loop claimed terminal completion")
			}
			if !errors.Is(err, errControllerOwnership) || err.Error() != errControllerOwnership.Error() {
				t.Fatalf("ownership error contract changed: %v", err)
			}
			want := map[string]string{
				"denied": "refresh-issue", "stalled": "refresh-issue", "session-ends-during-issue": "refresh-issue",
				"wrong-origin": "refresh-proof", "wrong-sequence": "refresh-proof", "bad-signature": "refresh-proof",
				"intent-failed": "refresh-intent", "result-failed": "refresh-record", "stalled-result": "refresh-record", "ack-then-disconnect": "refresh-record", "expired": "refresh-state",
			}[fault]
			if got := OwnershipFailureStage(err); got == "" || want != "" && got != want {
				t.Fatalf("failure stage=%q want=%q", got, want)
			}
			if a.issueCancelled {
				t.Fatal("the session's cancellation reached the in-flight ownership issue")
			}
			channel.Close()
			if fault == "stalled-result" && time.Since(started) > 4*time.Second {
				t.Fatal("new proof expiry did not bound persistence")
			}
			before := a.issued
			if out.MaintainOwnership(context.Background(), a) == nil || a.issued != before {
				t.Fatal("interrupted owner resumed")
			}
			claim.mu.Lock()
			sequence, lost := claim.controller.sequence, claim.controller.lost
			claim.mu.Unlock()
			if !lost {
				t.Fatal("disconnect retained host authority")
			}
			expected := uint64(0)
			if fault == "valid" {
				expected = 2
			}
			if fault == "result-failed" || fault == "stalled-result" || fault == "ack-then-disconnect" {
				expected = 1
			}
			if fault == "ack-then-disconnect" && !a.durable {
				t.Fatal("host disconnect cut short the record of an acknowledged proof")
			}
			if sequence != expected {
				t.Fatalf("native durable sequence=%d want=%d", sequence, expected)
			}
			if a.recorded != int(expected) {
				t.Fatal("acknowledgement recording mismatch")
			}
			if _, err := claim.root.Stat(claimName); err != nil {
				t.Fatal("claim removed", err)
			}
		})
	}
}
func TestOwnershipExchangeRejectsStaleAcknowledgement(t *testing.T) {
	claim, key := controllerClaimFixture(t)
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := readControllerFrame(server); err != nil {
			return
		}
		_ = writeControllerFrame(server, "ownership-recorded", ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", claim.Digest(), 1, strings.Repeat("0", 64)})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := &ownershipExchangeAuthority{key: key, cancel: cancel}
	out := AdmissionExchangeOutcome{continuity: &controllerContinuity{stream: client, key: key.Public().(ed25519.PublicKey), claim: claim.Digest(), admission: InitializationAdmission{Request: claim.record.Request, OwnershipSHA256: claim.controller.origin, ObservedAt: claim.controller.observedAt, ValidUntil: claim.controller.until}}}
	if out.MaintainOwnership(ctx, a) == nil || a.recorded != 0 || a.issued != 1 {
		t.Fatal("stale proof acknowledgement accepted")
	}
	<-done
}

// ackThenCloseStream answers the first ownership proof with its exact
// acknowledgement followed by end of stream, both delivered to the reader
// before the controller's write returns: the reader enqueues the ack and
// cancels on EOF while the refresh is not yet waiting for frames.
type ackThenCloseStream struct {
	readable chan []byte
	drained  chan struct{}
	pending  []byte
	once     bool
}

func (s *ackThenCloseStream) Read(p []byte) (int, error) {
	if len(s.pending) == 0 {
		chunk, ok := <-s.readable
		if !ok {
			close(s.drained)
			return 0, io.EOF
		}
		s.pending = chunk
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}
func (s *ackThenCloseStream) Write(p []byte) (int, error) {
	if s.once {
		return 0, io.ErrClosedPipe
	}
	s.once = true
	frame, err := readControllerFrame(bytes.NewReader(p))
	var proof ControllerOwnershipProof
	if err != nil || json.Unmarshal(frame.Document, &proof) != nil {
		return 0, io.ErrClosedPipe
	}
	sum := sha256.Sum256(frame.Document)
	var ack bytes.Buffer
	_ = writeControllerFrame(&ack, "ownership-recorded", ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: proof.ClaimSHA256, Sequence: proof.Sequence, ProofSHA256: hex.EncodeToString(sum[:])})
	s.readable <- ack.Bytes()
	close(s.readable)
	<-s.drained
	time.Sleep(10 * time.Millisecond)
	return len(p), nil
}
func (s *ackThenCloseStream) Close() error { return nil }

// A host that acknowledges a proof and disconnects at once races the reader's
// end-of-stream cancellation; the acknowledgement must still be recorded.
func TestOwnershipAcknowledgementBeforeDisconnectIsRecorded(t *testing.T) {
	for attempt := 0; attempt < 25; attempt++ {
		claim, key := controllerClaimFixture(t)
		stream := &ackThenCloseStream{readable: make(chan []byte, 1), drained: make(chan struct{})}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		a := &ownershipExchangeAuthority{key: key, cancel: func() {}}
		admission := InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: claim.record.Request, OwnershipSHA256: claim.controller.origin, ObservedAt: claim.controller.observedAt, ValidUntil: claim.controller.until}
		out := AdmissionExchangeOutcome{continuity: &controllerContinuity{stream: stream, key: key.Public().(ed25519.PublicKey), admission: admission, claim: claim.Digest()}}
		err := out.MaintainOwnership(ctx, a)
		cancel()
		if err == nil || a.recorded != 1 {
			t.Fatalf("attempt %d: disconnect after acknowledgement lost it: recorded=%d err=%v", attempt, a.recorded, err)
		}
	}
}
