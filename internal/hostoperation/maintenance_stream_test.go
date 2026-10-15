// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func streamChallenge(t *testing.T, conn net.Conn) (MaintenanceChallenge, []byte) {
	t.Helper()
	raw, err := ReadMaintenanceMessage(conn, 4096)
	var challenge MaintenanceChallenge
	if err != nil || !decodeExactMaintenance(raw, &challenge) || challenge.Schema != "HostMaintenanceChallengeV1" {
		t.Fatal("challenge unavailable", err)
	}
	return challenge, raw
}
func streamCommand(t *testing.T, key ed25519.PrivateKey, challenge MaintenanceChallenge, previous []byte, sequence uint64, kind string) []byte {
	t.Helper()
	command := MaintenanceCommand{"HostMaintenanceCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce, sequence, maintenanceDigest(previous), kind, nil, time.Now().UTC(), challenge.ValidUntil}
	if kind == "pitr-bytes" || kind == "route-bytes" || kind == "provider-boundary" {
		command.Payload = []byte(`{"receipt":"fixture"}`)
	}
	return signMaintenanceCommand(t, key, command)
}
func maintenanceStreamExpiry(t *testing.T, p *maintenanceProtocol, until time.Time) {
	t.Helper()
	request := p.request.request
	request.ValidUntil = until
	parsed, err := ParseMaintenanceRequest(marshalMaintenance(t, request), time.Now().UTC())
	if err != nil {
		t.Fatal("expiry fixture request", err)
	}
	p.request = parsed
	p.challenge.RequestSHA256, p.challenge.ValidUntil = parsed.SHA256(), until
	raw, err := json.Marshal(p.challenge)
	if err != nil {
		t.Fatal(err)
	}
	p.previous = maintenanceDigest(raw)
}

func waitMaintenanceStream(t *testing.T, done <-chan error, success bool) {
	t.Helper()
	select {
	case err := <-done:
		if (err == nil) != success {
			t.Fatal("stream completion decision", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("maintenance stream did not terminate")
	}
}

func TestMaintenanceStreamBindsEveryResultAndRequiresSignedFinish(t *testing.T) {
	for _, finish := range []bool{true, false} {
		t.Run(map[bool]string{true: "acknowledged", false: "missing final acknowledgement"}[finish], func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			var calls atomic.Int32
			// The native stage execution is covered separately. This fixture tests
			// real signed sequencing and stream lifetime without host effects.
			p.execute = func(ctx context.Context, command MaintenanceCommand) (any, error) {
				calls.Add(1)
				return struct {
					Stage string `json:"stage"`
				}{command.Kind}, ctx.Err()
			}
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan error, 1)
			go func() { done <- serveMaintenanceProtocol(context.Background(), server, p) }()
			challenge, previous := streamChallenge(t, client)
			sequence := uint64(0)
			for _, kind := range []string{"begin", "pause-pitr", "drain-pitr", "bridge-pitr", "pitr-bytes", "route-bytes", "provider-boundary", "stop-services", "stop-engine"} {
				sequence++
				signed := streamCommand(t, key, challenge, previous, sequence, kind)
				if err := WriteMaintenanceMessage(client, signed, MaxMaintenanceCommandBytes); err != nil {
					t.Fatal(err)
				}
				raw, err := ReadMaintenanceMessage(client, 32768)
				var result MaintenanceCommandResult
				if err != nil || !decodeExactMaintenance(raw, &result) || result.Kind != kind || result.Sequence != sequence || result.ChallengeNonce != challenge.Nonce || result.RequestSHA256 != challenge.RequestSHA256 {
					t.Fatal("unbound stream result", err)
				}
				previous = raw
			}
			if finish {
				signed := streamCommand(t, key, challenge, previous, sequence+1, "finish")
				if err := WriteMaintenanceMessage(client, signed, MaxMaintenanceCommandBytes); err != nil {
					t.Fatal(err)
				}
				var trailing [1]byte
				if n, err := client.Read(trailing[:]); n != 0 || err == nil {
					t.Fatal("unexpected trailing acknowledgement output")
				}
			} else {
				_ = client.Close()
			}
			waitMaintenanceStream(t, done, finish)
			expected := int32(9)
			if finish {
				expected++
			}
			if calls.Load() != expected || !p.failed {
				t.Fatal("stream retained authority or executed an extra stage")
			}
		})
	}
}

func TestMaintenanceStreamDisconnectAndPipeliningCancelActiveStage(t *testing.T) {
	for _, fault := range []string{"disconnect", "pipeline", "parent cancellation", "request expiry"} {
		t.Run(fault, func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			if fault == "request expiry" {
				maintenanceStreamExpiry(t, p, time.Now().UTC().Add(time.Second))
			}
			entered, recorded := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			p.execute = func(ctx context.Context, _ MaintenanceCommand) (any, error) {
				calls.Add(1)
				close(entered)
				<-ctx.Done()
				close(recorded)
				return nil, ctx.Err()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan error, 1)
			go func() { done <- serveMaintenanceProtocol(ctx, server, p) }()
			challenge, previous := streamChallenge(t, client)
			signed := streamCommand(t, key, challenge, previous, 1, "begin")
			if err := WriteMaintenanceMessage(client, signed, MaxMaintenanceCommandBytes); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("stage not entered")
			}
			switch fault {
			case "disconnect":
				_ = client.Close()
			case "pipeline":
				_ = WriteMaintenanceMessage(client, signed, MaxMaintenanceCommandBytes)
			case "parent cancellation":
				cancel()
			}
			waitMaintenanceStream(t, done, false)
			select {
			case <-recorded:
			default:
				t.Fatal("stream returned before active stage recorded its outcome")
			}
			if calls.Load() != 1 || !p.failed {
				t.Fatal("disconnect/pipeline retried a host effect")
			}
		})
	}
}

func TestMaintenanceStreamRejectsInputWithoutHostEffects(t *testing.T) {
	for _, fault := range []string{"oversized", "zero size", "partial header", "bad signature", "finish early", "idle expiry", "blocked output"} {
		t.Run(fault, func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			var calls atomic.Int32
			p.execute = func(context.Context, MaintenanceCommand) (any, error) { calls.Add(1); return nil, nil }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "idle expiry" || fault == "blocked output" {
				maintenanceStreamExpiry(t, p, time.Now().UTC().Add(300*time.Millisecond))
			}
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan error, 1)
			go func() { done <- serveMaintenanceProtocol(ctx, server, p) }()
			if fault != "blocked output" {
				challenge, previous := streamChallenge(t, client)
				switch fault {
				case "oversized", "zero size":
					var header [4]byte
					if fault == "oversized" {
						binary.BigEndian.PutUint32(header[:], uint32(MaxMaintenanceCommandBytes+1))
					}
					_, _ = client.Write(header[:])
				case "partial header":
					_, _ = client.Write([]byte{0, 1})
					cancel()
				case "bad signature":
					signed := streamCommand(t, key, challenge, previous, 1, "begin")
					signed[len(signed)-3] ^= 1
					_ = WriteMaintenanceMessage(client, signed, MaxMaintenanceCommandBytes)
				case "finish early":
					_ = WriteMaintenanceMessage(client, streamCommand(t, key, challenge, previous, 1, "finish"), MaxMaintenanceCommandBytes)
				}
			}
			waitMaintenanceStream(t, done, false)
			if calls.Load() != 0 || !p.failed || !noMaintenanceFence(p.root) {
				t.Fatal("invalid stream reached a host effect")
			}
		})
	}
}

func TestMaintenanceStreamConcreteAdmissionCannotAuthorizeUnenrolledHost(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	request := marshalMaintenance(t, p.request.request)
	signed, err := json.Marshal(MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", request, ed25519.Sign(key, MaintenanceSigningBytes(request))})
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- ServeEnrolledMaintenance(context.Background(), p.root, nil, "", p.pin, server) }()
	if WriteMaintenanceMessage(client, signed, MaxMaintenanceEnvelopeBytes) != nil {
		t.Fatal("admission framing failed")
	}
	challenge, previous := streamChallenge(t, client)
	if WriteMaintenanceMessage(client, streamCommand(t, key, challenge, previous, 1, "begin"), MaxMaintenanceCommandBytes) != nil {
		t.Fatal("begin framing failed")
	}
	waitMaintenanceStream(t, done, false)
	if !noMaintenanceFence(p.root) {
		t.Fatal("signed stream alone created a maintenance fence")
	}
}

type maintenanceShortWriter struct{}

func (maintenanceShortWriter) Write(raw []byte) (int, error) { return len(raw) - 1, nil }

func TestMaintenanceMessageFramingBoundsAndShortIO(t *testing.T) {
	var wire bytes.Buffer
	raw := []byte(`{"schema":"fixture"}`)
	if WriteMaintenanceMessage(&wire, raw, 64) != nil {
		t.Fatal("write frame")
	}
	read, err := ReadMaintenanceMessage(&wire, 64)
	if err != nil || !bytes.Equal(read, raw) {
		t.Fatal("frame bytes changed")
	}
	if WriteMaintenanceMessage(maintenanceShortWriter{}, raw, 64) == nil || WriteMaintenanceMessage(io.Discard, raw, 1) == nil || WriteMaintenanceMessage(io.Discard, nil, 64) == nil {
		t.Fatal("invalid frame write accepted")
	}
	for _, raw := range [][]byte{nil, {0, 0}, {0, 0, 0, 0}, {0, 0, 0, 65}, {0, 0, 0, 2, 'x'}} {
		if _, err := ReadMaintenanceMessage(bytes.NewReader(raw), 64); err == nil {
			t.Fatal("invalid frame read accepted")
		}
	}
}

func TestMaintenanceStreamRefreshExtendsOnlyCurrentRequestDeadline(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	oldUntil := time.Now().UTC().Add(500 * time.Millisecond)
	maintenanceStreamExpiry(t, p, oldUntil)
	original := p.request.request
	var calls atomic.Int32
	p.execute = func(ctx context.Context, command MaintenanceCommand) (any, error) {
		calls.Add(1)
		return command.Kind, ctx.Err()
	}
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- serveMaintenanceProtocol(context.Background(), server, p) }()
	challenge, previous := streamChallenge(t, client)
	if WriteMaintenanceMessage(client, streamCommand(t, key, challenge, previous, 1, "begin"), MaxMaintenanceCommandBytes) != nil {
		t.Fatal("begin")
	}
	previous, err := ReadMaintenanceMessage(client, 32768)
	if err != nil {
		t.Fatal(err)
	}
	next := original
	next.IssuedAt, next.ValidUntil = time.Now().UTC(), time.Now().UTC().Add(2*time.Second)
	nextRaw := marshalMaintenance(t, next)
	envelope, err := json.Marshal(MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", nextRaw, ed25519.Sign(key, MaintenanceSigningBytes(nextRaw))})
	if err != nil {
		t.Fatal(err)
	}
	command := MaintenanceCommand{"HostMaintenanceCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce, 2, maintenanceDigest(previous), "refresh", envelope, time.Now().UTC(), challenge.ValidUntil}
	if WriteMaintenanceMessage(client, signMaintenanceCommand(t, key, command), MaxMaintenanceCommandBytes) != nil {
		t.Fatal("refresh")
	}
	previous, err = ReadMaintenanceMessage(client, 32768)
	var result MaintenanceCommandResult
	if err != nil || !decodeExactMaintenance(previous, &result) || result.RequestSHA256 != maintenanceDigest(nextRaw) {
		t.Fatal("refresh result", err)
	}
	// Cross the old deadline before the next command: the stream must have
	// extended its pending read as well as its protocol request.
	timer := time.NewTimer(time.Until(oldUntil.Add(50 * time.Millisecond)))
	<-timer.C
	challenge.RequestSHA256, challenge.ValidUntil = result.RequestSHA256, next.ValidUntil
	if WriteMaintenanceMessage(client, streamCommand(t, key, challenge, previous, 3, "pause-pitr"), MaxMaintenanceCommandBytes) != nil {
		t.Fatal("old deadline ended refreshed stream")
	}
	if _, err := ReadMaintenanceMessage(client, 32768); err != nil {
		t.Fatal("refreshed command refused", err)
	}
	_ = client.Close()
	waitMaintenanceStream(t, done, false)
	if calls.Load() != 3 {
		t.Fatal("wrong refreshed host stages")
	}
}
