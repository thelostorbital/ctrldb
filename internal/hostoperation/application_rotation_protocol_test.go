// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func marshalRotationProtocol(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rotationProtocolFixture(t *testing.T) (*applicationRotationProtocol, ed25519.PrivateKey) {
	t.Helper()
	_, _, _, _, review := rotationReviewFixture(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.Chmod(root.Name(), 0700); err != nil {
		t.Fatal(err)
	}
	if !noMaintenanceFence(root) {
		t.Fatal("fixture root is not initially clear")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(root, "controller-session.pub", public); err != nil {
		t.Fatal(err)
	}
	request := rotationRequestBytes(t, rotationRequestFixture(t, review))
	signed := marshalRotationProtocol(t, ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", request, ed25519.Sign(private, ApplicationRotationSigningBytes(request))})
	p, err := newApplicationRotationProtocol(root, nil, "", maintenanceDigest(public), signed, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	return p, private
}
func rotationCommand(p *applicationRotationProtocol, kind string) ApplicationRotationCommand {
	return ApplicationRotationCommand{"HostApplicationRotationCommandV1", p.request.request.Review.OperationID, p.request.SHA256(), p.challenge.Nonce, p.sequence + 1, p.previous, kind, nil, time.Now().UTC(), p.request.request.ValidUntil}
}
func signRotationCommand(t *testing.T, key ed25519.PrivateKey, c ApplicationRotationCommand) []byte {
	t.Helper()
	raw := marshalRotationProtocol(t, c)
	return marshalRotationProtocol(t, ApplicationRotationCommandEnvelope{"HostApplicationRotationCommandEnvelopeV1", raw, ed25519.Sign(key, ApplicationRotationCommandSigningBytes(raw))})
}

func TestApplicationRotationProtocolRefusesUnboundCommandsBeforeExecution(t *testing.T) {
	for _, fault := range []string{"signature", "domain", "schema", "operation", "request", "nonce", "sequence", "previous", "future", "expired", "too-long", "before-challenge", "after-request", "payload", "empty-payload", "oversized-payload", "unknown", "early-evidence", "early-finish", "unknown-field", "duplicate", "trailing", "oversized", "key-replaced", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			p, key := rotationProtocolFixture(t)
			calls := 0
			p.execute = func(context.Context, ApplicationRotationCommand) (any, error) { calls++; return nil, nil }
			c := rotationCommand(p, "begin")
			switch fault {
			case "schema":
				c.Schema = "HostMaintenanceCommandV1"
			case "operation":
				c.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "request":
				c.RequestSHA256 = strings.Repeat("f", 64)
			case "nonce":
				c.ChallengeNonce = strings.Repeat("f", 64)
			case "sequence":
				c.Sequence = 2
			case "previous":
				c.PreviousSHA256 = strings.Repeat("f", 64)
			case "future":
				c.IssuedAt = time.Now().UTC().Add(time.Minute)
			case "expired":
				c.ValidUntil = time.Now().UTC()
			case "too-long":
				c.ValidUntil = c.IssuedAt.Add(3 * time.Minute)
			case "before-challenge":
				c.IssuedAt = p.challenge.IssuedAt.Add(-time.Second)
			case "after-request":
				c.ValidUntil = p.request.request.ValidUntil.Add(time.Second)
			case "payload":
				c.Payload = []byte{}
			case "empty-payload":
				c.Kind = "refresh"
			case "oversized-payload":
				c.Kind = "controller-evidence"
				c.Payload = bytes.Repeat([]byte{'x'}, MaxApplicationRotationEvidenceBytes+1)
			case "unknown":
				c.Kind = "rotate-password"
			case "early-evidence":
				c.Kind = "controller-evidence"
				c.Payload = []byte("{}")
			case "early-finish":
				c.Kind = "finish"
			}
			raw := signRotationCommand(t, key, c)
			switch fault {
			case "signature":
				raw[len(raw)-4] ^= 1
			case "domain":
				b := marshalRotationProtocol(t, c)
				raw = marshalRotationProtocol(t, ApplicationRotationCommandEnvelope{"HostApplicationRotationCommandEnvelopeV1", b, ed25519.Sign(key, MaintenanceCommandSigningBytes(b))})
			case "unknown-field":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"HostApplicationRotationCommandEnvelopeV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			case "oversized":
				raw = bytes.Repeat([]byte{'x'}, MaxApplicationRotationCommandBytes+1)
			case "key-replaced":
				if err := p.root.Rename("controller-session.pub", "old.pub"); err != nil {
					t.Fatal(err)
				}
				if err := writeEnrollmentFile(p.root, "controller-session.pub", p.key); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if _, err := p.dispatch(ctx, raw); err == nil || calls != 0 || !p.failed {
				t.Fatal("invalid command reached executor", err, calls)
			}
			if _, err := p.dispatch(context.Background(), signRotationCommand(t, key, rotationCommand(p, "begin"))); err == nil || calls != 0 {
				t.Fatal("failed protocol revived")
			}
		})
	}
}

func TestApplicationRotationProtocolBindsRefreshAndInvalidatesEvidence(t *testing.T) {
	p, key := rotationProtocolFixture(t)
	p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) { return c.Kind, ctx.Err() }
	send := func(c ApplicationRotationCommand) ApplicationRotationCommandResult {
		t.Helper()
		result, err := p.dispatch(context.Background(), signRotationCommand(t, key, c))
		if err != nil {
			t.Fatal(c.Kind, err)
		}
		if result.Sequence != c.Sequence || result.ChallengeNonce != c.ChallengeNonce || result.CommandSHA256 != maintenanceDigest(marshalRotationProtocol(t, c)) || p.previous != maintenanceDigest(marshalRotationProtocol(t, result)) {
			t.Fatal("unbound receipt")
		}
		return result
	}
	send(rotationCommand(p, "begin"))
	send(rotationCommand(p, "recovery"))
	c := rotationCommand(p, "controller-evidence")
	c.Payload = []byte("{}")
	send(c)
	send(rotationCommand(p, "revalidate"))
	old := p.request.SHA256()
	next := p.request.request
	next.IssuedAt = time.Now().UTC()
	next.ValidUntil = next.ValidUntil.Add(time.Second)
	b := rotationRequestBytes(t, next)
	c = rotationCommand(p, "refresh")
	c.Payload = marshalRotationProtocol(t, ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", b, ed25519.Sign(key, ApplicationRotationSigningBytes(b))})
	result := send(c)
	if p.stage != 1 || result.RequestSHA256 == old || result.RequestSHA256 != maintenanceDigest(b) || ApplicationRotationCommandAllowed(p.stage, "controller-evidence") {
		t.Fatal("refresh retained old evidence")
	}
	send(rotationCommand(p, "recovery"))
	c = rotationCommand(p, "controller-evidence")
	c.Payload = []byte("{}")
	send(c)
	send(rotationCommand(p, "finish"))
	if !p.failed {
		t.Fatal("finish retained authority")
	}
}

func TestApplicationRotationProtocolRejectsReplayAndConcreteUnsignedCustody(t *testing.T) {
	p, key := rotationProtocolFixture(t)
	// A correctly signed request cannot replace actual native admission.
	if _, err := p.dispatch(context.Background(), signRotationCommand(t, key, rotationCommand(p, "begin"))); err == nil || p.session != nil {
		t.Fatal("unenrolled host retained custody")
	}
	p, key = rotationProtocolFixture(t)
	calls := 0
	p.execute = func(context.Context, ApplicationRotationCommand) (any, error) { calls++; return nil, nil }
	raw := signRotationCommand(t, key, rotationCommand(p, "begin"))
	if _, err := p.dispatch(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.dispatch(context.Background(), raw); err == nil || calls != 1 {
		t.Fatal("replayed begin executed")
	}
}

func TestApplicationRotationStreamFinishesAndCancelsActiveRead(t *testing.T) {
	for _, fault := range []string{"finish", "disconnect", "pipeline", "cancel", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			p, key := rotationProtocolFixture(t)
			if fault == "expiry" {
				next := p.request.request
				next.ValidUntil = time.Now().UTC().Add(500 * time.Millisecond)
				var err error
				p.request, err = ParseApplicationRotationRequest(rotationRequestBytes(t, next), time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				p.challenge.RequestSHA256 = p.request.SHA256()
				p.challenge.ValidUntil = next.ValidUntil
				p.previous = maintenanceDigest(marshalRotationProtocol(t, p.challenge))
			}
			entered := make(chan struct{})
			var calls atomic.Int32
			p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) {
				calls.Add(1)
				if fault != "finish" {
					close(entered)
					<-ctx.Done()
				}
				return c.Kind, ctx.Err()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan error, 1)
			go func() { done <- serveApplicationRotationProtocol(ctx, server, p) }()
			raw, err := ReadMaintenanceMessage(client, 4096)
			var challenge ApplicationRotationChallenge
			if err != nil || !decodeExactMaintenance(raw, &challenge) {
				t.Fatal("challenge", err)
			}
			c := ApplicationRotationCommand{"HostApplicationRotationCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce, 1, maintenanceDigest(raw), "begin", nil, time.Now().UTC(), challenge.ValidUntil}
			signed := signRotationCommand(t, key, c)
			if err := WriteMaintenanceMessage(client, signed, MaxApplicationRotationCommandBytes); err != nil {
				t.Fatal(err)
			}
			if fault == "finish" {
				raw, err = ReadMaintenanceMessage(client, 32768)
				var result ApplicationRotationCommandResult
				if err != nil || !decodeExactMaintenance(raw, &result) || result.Sequence != 1 || result.CommandSHA256 != maintenanceDigest(marshalRotationProtocol(t, c)) {
					t.Fatal("result", err)
				}
				c.Kind = "finish"
				c.Sequence = 2
				c.PreviousSHA256 = maintenanceDigest(raw)
				c.IssuedAt = time.Now().UTC()
				if err := WriteMaintenanceMessage(client, signRotationCommand(t, key, c), MaxApplicationRotationCommandBytes); err != nil {
					t.Fatal(err)
				}
				var trailing [1]byte
				if n, err := client.Read(trailing[:]); n != 0 || err == nil {
					t.Fatal("unexpected trailing reply")
				}
			} else {
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("read did not start")
				}
				switch fault {
				case "disconnect":
					_ = client.Close()
				case "pipeline":
					_ = WriteMaintenanceMessage(client, signed, MaxApplicationRotationCommandBytes)
				case "cancel":
					cancel()
				}
			}
			waitMaintenanceStream(t, done, fault == "finish")
			expected := int32(1)
			if fault == "finish" {
				expected = 2
			}
			if calls.Load() != expected || !p.failed {
				t.Fatal("extra operation or retained authority")
			}
		})
	}
}

func TestApplicationRotationStreamConcreteAdmissionRequiresNativeCustody(t *testing.T) {
	p, key := rotationProtocolFixture(t)
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- ServeEnrolledApplicationRotation(context.Background(), p.root, nil, "", p.pin, server) }()
	if WriteMaintenanceMessage(client, p.signed, MaxApplicationRotationEnvelopeBytes) != nil {
		t.Fatal("admission write")
	}
	raw, err := ReadMaintenanceMessage(client, 4096)
	var challenge ApplicationRotationChallenge
	if err != nil || !decodeExactMaintenance(raw, &challenge) {
		t.Fatal("challenge", err)
	}
	c := ApplicationRotationCommand{"HostApplicationRotationCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce, 1, maintenanceDigest(raw), "begin", nil, time.Now().UTC(), challenge.ValidUntil}
	if WriteMaintenanceMessage(client, signRotationCommand(t, key, c), MaxApplicationRotationCommandBytes) != nil {
		t.Fatal("begin write")
	}
	waitMaintenanceStream(t, done, false)
	if !noMaintenanceFence(p.root) {
		t.Fatal("read-only admission created a fence")
	}
}

func TestApplicationRotationStreamRefreshExtendsReadDeadline(t *testing.T) {
	p, key := rotationProtocolFixture(t)
	initial := p.request.request
	initial.ValidUntil = time.Now().UTC().Add(time.Second)
	var err error
	p.request, err = ParseApplicationRotationRequest(rotationRequestBytes(t, initial), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p.challenge.RequestSHA256 = p.request.SHA256()
	p.challenge.ValidUntil = initial.ValidUntil
	p.previous = maintenanceDigest(marshalRotationProtocol(t, p.challenge))
	var retained context.Context
	p.execute = func(ctx context.Context, c ApplicationRotationCommand) (any, error) {
		if c.Kind == "begin" {
			retained = p.ctx
		}
		if retained == nil || retained.Err() != nil {
			t.Error("command cancellation ended stream lifetime")
		}
		return c.Kind, ctx.Err()
	}
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- serveApplicationRotationProtocol(context.Background(), server, p) }()
	previous, err := ReadMaintenanceMessage(client, 4096)
	if err != nil {
		t.Fatal(err)
	}
	challenge := p.challenge
	command := ApplicationRotationCommand{"HostApplicationRotationCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce, 1, maintenanceDigest(previous), "begin", nil, time.Now().UTC(), challenge.ValidUntil}
	if WriteMaintenanceMessage(client, signRotationCommand(t, key, command), MaxApplicationRotationCommandBytes) != nil {
		t.Fatal("begin")
	}
	previous, err = ReadMaintenanceMessage(client, 32768)
	if err != nil {
		t.Fatal(err)
	}
	next := initial
	next.IssuedAt = time.Now().UTC()
	next.ValidUntil = next.IssuedAt.Add(5 * time.Second)
	b := rotationRequestBytes(t, next)
	command.Kind = "refresh"
	command.Sequence = 2
	command.PreviousSHA256 = maintenanceDigest(previous)
	command.IssuedAt = time.Now().UTC()
	command.Payload = marshalRotationProtocol(t, ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", b, ed25519.Sign(key, ApplicationRotationSigningBytes(b))})
	if WriteMaintenanceMessage(client, signRotationCommand(t, key, command), MaxApplicationRotationCommandBytes) != nil {
		t.Fatal("refresh")
	}
	previous, err = ReadMaintenanceMessage(client, 32768)
	var result ApplicationRotationCommandResult
	if err != nil || !decodeExactMaintenance(previous, &result) || result.RequestSHA256 != maintenanceDigest(b) {
		t.Fatal("refresh result", err)
	}
	timer := time.NewTimer(time.Until(initial.ValidUntil.Add(50 * time.Millisecond)))
	<-timer.C
	command.Kind = "finish"
	command.Sequence = 3
	command.PreviousSHA256 = maintenanceDigest(previous)
	command.RequestSHA256 = result.RequestSHA256
	command.Payload = nil
	command.IssuedAt = time.Now().UTC()
	command.ValidUntil = next.ValidUntil
	if WriteMaintenanceMessage(client, signRotationCommand(t, key, command), MaxApplicationRotationCommandBytes) != nil {
		t.Fatal("refreshed finish")
	}
	var trailing [1]byte
	if n, err := client.Read(trailing[:]); n != 0 || err == nil {
		t.Fatal("trailing response")
	}
	waitMaintenanceStream(t, done, true)
	if retained.Err() == nil {
		t.Fatal("stream lifetime survived finish")
	}
}
