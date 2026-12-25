// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func maintenanceResumeProtocolFixture(t *testing.T) (*maintenanceProtocol, ed25519.PrivateKey) {
	t.Helper()
	old, key := maintenanceProtocolFixture(t)
	review := old.request.review
	review.Action = "restart"
	request := marshalMaintenance(t, maintenanceRequestFixture(t, review, time.Now().UTC().Add(-time.Second)))
	signed := marshalResumeCommandValue(t, MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", request, ed25519.Sign(key, MaintenanceSigningBytes(request))})
	p, err := newMaintenanceResumeProtocol(old.root, nil, "", old.pin, signed, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	if p.challenge.Schema != "HostMaintenanceResumeChallengeV1" ||
		p.previous != maintenanceDigest(marshalResumeCommandValue(t, p.challenge)) ||
		!noMaintenanceFence(p.root) || p.resumeSession != nil {
		t.Fatal("invalid challenge or admission acquired host authority")
	}
	return p, key
}

func resumeProtocolCommand(p *maintenanceProtocol, kind string) MaintenanceCommand {
	c := maintenanceProtocolCommand(p, kind)
	c.Schema = "HostMaintenanceResumeCommandV1"
	if kind == "resume-pitr" || kind == "resume-completion-health" {
		c.Payload = []byte("{}")
	}
	return c
}

func TestMaintenanceResumeProtocolOrderedPendingAndFinish(t *testing.T) {
	p, key := maintenanceResumeProtocolFixture(t)
	calls, probes := 0, 0
	p.execute = func(ctx context.Context, c MaintenanceCommand) (any, error) {
		calls++
		if deadline, ok := ctx.Deadline(); !ok || deadline != c.ValidUntil {
			t.Fatal("stage deadline missing")
		}
		if c.Kind == "resume-recovered-health" {
			probes++
			if probes == 1 {
				return maintenanceResumeHealthProbe{Pending: true}, nil
			}
			return maintenanceResumeHealthProbe{Health: &maintenanceRecoveredHealth{}}, nil
		}
		return struct{}{}, nil
	}
	kinds := []string{"resume-begin", "resume-engine", "resume-services", "resume-health", "resume-pitr",
		"resume-recovered-health", "resume-recovered-health", "resume-completion-health", "resume-complete-boot", "resume-complete", "finish"}
	for index, kind := range kinds {
		stage := p.stage
		command := resumeProtocolCommand(p, kind)
		result, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, command))
		if err != nil || result.Schema != "HostMaintenanceResumeCommandResultV1" || result.Sequence != uint64(index+1) {
			t.Fatalf("%s: %v", kind, err)
		}
		want := stage + 1
		if index == 5 {
			want = stage
		}
		if p.stage != want || p.previous != maintenanceDigest(marshalResumeCommandValue(t, result)) {
			t.Fatal("incorrect pending stage or chain")
		}
	}
	if calls != len(kinds) || p.stage != 10 {
		t.Fatal("wrong completed sequence")
	}
	if _, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, resumeProtocolCommand(p, "finish"))); err == nil || calls != len(kinds) {
		t.Fatal("repeated terminal command executed")
	}
}

func TestMaintenanceResumeProtocolRefusesBeforeExecution(t *testing.T) {
	for _, mode := range []string{"old-domain", "wrong-stage", "wrong-nonce", "wrong-chain", "wrong-sequence", "expired", "cancelled", "bad-payload", "native-missing"} {
		t.Run(mode, func(t *testing.T) {
			p, key := maintenanceResumeProtocolFixture(t)
			calls := 0
			if mode != "native-missing" {
				p.execute = func(context.Context, MaintenanceCommand) (any, error) { calls++; return struct{}{}, nil }
			}
			c := resumeProtocolCommand(p, "resume-begin")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "wrong-stage":
				c.Kind = "resume-engine"
			case "wrong-nonce":
				c.ChallengeNonce = maintenanceDigest([]byte("other"))
			case "wrong-chain":
				c.PreviousSHA256 = maintenanceDigest([]byte("other"))
			case "wrong-sequence":
				c.Sequence++
			case "expired":
				c.ValidUntil = time.Now().UTC().Add(-time.Second)
			case "cancelled":
				cancel()
			case "bad-payload":
				c.Payload = []byte("{}")
			}
			raw := signMaintenanceResumeCommand(t, key, c)
			if mode == "old-domain" {
				raw = signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "begin"))
			}
			if _, err := p.dispatch(ctx, raw); err == nil || !p.failed || calls != 0 || p.resumeSession != nil || !noMaintenanceFence(p.root) {
				t.Fatal("refusal acquired authority or executed stage")
			}
		})
	}
}

func TestMaintenanceResumeProtocolProbeBoundAndMalformedReceipt(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		p, key := maintenanceResumeProtocolFixture(t)
		p.stage = 5
		calls := 0
		p.execute = func(context.Context, MaintenanceCommand) (any, error) {
			calls++
			if malformed {
				return maintenanceResumeHealthProbe{Pending: true, Health: &maintenanceRecoveredHealth{}}, nil
			}
			return maintenanceResumeHealthProbe{Pending: true}, nil
		}
		limit := 64
		if malformed {
			limit = 0
		}
		for i := 0; i < limit; i++ {
			if _, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, resumeProtocolCommand(p, "resume-recovered-health"))); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, resumeProtocolCommand(p, "resume-recovered-health"))); err == nil {
			t.Fatal("accepted excess probe or malformed receipt")
		}
		wantCalls := limit
		if malformed {
			wantCalls = 1
		}
		if calls != wantCalls || !p.failed {
			t.Fatal("unexpected execution after limit")
		}
	}
}

func TestMaintenanceResumeProtocolRejectsStopAdmission(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	request := marshalMaintenance(t, p.request.request)
	signed, _ := json.Marshal(MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", request, ed25519.Sign(key, MaintenanceSigningBytes(request))})
	if _, err := newMaintenanceResumeProtocol(p.root, nil, "", p.pin, signed, time.Now().UTC()); err == nil || !noMaintenanceFence(p.root) {
		t.Fatal("stop admission accepted for recovery")
	}
}

func TestMaintenanceResumeProtocolRefreshRebindsRequest(t *testing.T) {
	for _, stage := range []int{1, 6, 7} {
		p, key := maintenanceResumeProtocolFixture(t)
		p.stage = stage
		calls := 0
		p.execute = func(context.Context, MaintenanceCommand) (any, error) { calls++; return struct{}{}, nil }
		old := p.request.SHA256()
		next := p.request.request
		next.IssuedAt, next.ValidUntil = time.Now().UTC(), next.ValidUntil.Add(time.Second)
		raw := marshalMaintenance(t, next)
		command := resumeProtocolCommand(p, "refresh")
		command.Payload = marshalResumeCommandValue(t, MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", raw, ed25519.Sign(key, MaintenanceSigningBytes(raw))})
		result, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, command))
		if stage == 7 {
			if err == nil || calls != 0 {
				t.Fatal("refresh after final health reached executor")
			}
			continue
		}
		if err != nil || calls != 1 || p.stage != stage || old == p.request.SHA256() ||
			result.RequestSHA256 != p.request.SHA256() {
			t.Fatal("refresh did not bind next request", err)
		}
		kind := "resume-engine"
		if stage == 6 {
			kind = "resume-completion-health"
		}
		command = resumeProtocolCommand(p, kind)
		command.RequestSHA256 = old
		if _, err := p.dispatch(context.Background(), signMaintenanceResumeCommand(t, key, command)); err == nil || calls != 1 {
			t.Fatal("previous request remained usable")
		}
	}
}

func TestMaintenanceResumeProtocolStreamRequiresTerminalAcknowledgement(t *testing.T) {
	for _, finish := range []bool{true, false} {
		p, key := maintenanceResumeProtocolFixture(t)
		p.execute = func(_ context.Context, c MaintenanceCommand) (any, error) {
			if c.Kind == "resume-recovered-health" {
				return maintenanceResumeHealthProbe{Health: &maintenanceRecoveredHealth{}}, nil
			}
			return struct{}{}, nil
		}
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()
		done := make(chan error, 1)
		go func() { done <- serveMaintenanceProtocol(context.Background(), server, p) }()
		previous, err := ReadMaintenanceMessage(client, 4096)
		var challenge MaintenanceChallenge
		if err != nil || !decodeExactMaintenance(previous, &challenge) || challenge.Schema != "HostMaintenanceResumeChallengeV1" {
			t.Fatal("wrong recovery challenge")
		}
		kinds := []string{"resume-begin", "resume-engine", "resume-services", "resume-health", "resume-pitr",
			"resume-recovered-health", "resume-completion-health", "resume-complete-boot", "resume-complete", "finish"}
		for index, kind := range kinds {
			if kind == "finish" && !finish {
				_ = client.Close()
				break
			}
			command := MaintenanceCommand{"HostMaintenanceResumeCommandV1", challenge.OperationID, challenge.RequestSHA256, challenge.Nonce,
				uint64(index + 1), maintenanceDigest(previous), kind, nil, time.Now().UTC(), challenge.ValidUntil}
			if kind == "resume-pitr" || kind == "resume-completion-health" {
				command.Payload = []byte("{}")
			}
			if err := WriteMaintenanceMessage(client, signMaintenanceResumeCommand(t, key, command), MaxMaintenanceCommandBytes); err != nil {
				t.Fatal(err)
			}
			if kind == "finish" {
				var trailing [1]byte
				if n, err := client.Read(trailing[:]); n != 0 || err == nil {
					t.Fatal("unexpected trailing result")
				}
				break
			}
			raw, err := ReadMaintenanceMessage(client, 32768)
			var result MaintenanceCommandResult
			if err != nil || !decodeExactMaintenance(raw, &result) || result.Schema != "HostMaintenanceResumeCommandResultV1" ||
				result.Kind != kind || result.Sequence != command.Sequence || result.RequestSHA256 != command.RequestSHA256 ||
				result.ChallengeNonce != challenge.Nonce {
				t.Fatal("unbound recovery receipt", err)
			}
			previous = raw
		}
		waitMaintenanceStream(t, done, finish)
		if !p.failed || p.resumeSession != nil {
			t.Fatal("stream retained authority")
		}
	}
}

func TestMaintenanceResumeProtocolDisconnectClosesCustodyAfterStage(t *testing.T) {
	p, key := maintenanceResumeProtocolFixture(t)
	custody := &maintenanceResumeSession{}
	p.resumeSession = custody
	entered, released := make(chan struct{}), make(chan struct{})
	p.execute = func(ctx context.Context, _ MaintenanceCommand) (any, error) {
		close(entered)
		<-ctx.Done()
		custody.mu.Lock()
		closed := custody.closed
		custody.mu.Unlock()
		if closed {
			t.Error("custody closed before active stage returned")
		}
		close(released)
		return nil, ctx.Err()
	}
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- serveMaintenanceProtocol(context.Background(), server, p) }()
	raw, err := ReadMaintenanceMessage(client, 4096)
	var challenge MaintenanceChallenge
	if err != nil || !decodeExactMaintenance(raw, &challenge) {
		t.Fatal("challenge unavailable")
	}
	command := MaintenanceCommand{"HostMaintenanceResumeCommandV1", challenge.OperationID, challenge.RequestSHA256,
		challenge.Nonce, 1, maintenanceDigest(raw), "resume-begin", nil, time.Now().UTC(), challenge.ValidUntil}
	if WriteMaintenanceMessage(client, signMaintenanceResumeCommand(t, key, command), MaxMaintenanceCommandBytes) != nil {
		t.Fatal("command unavailable")
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("stage not entered")
	}
	_ = client.Close()
	waitMaintenanceStream(t, done, false)
	select {
	case <-released:
	default:
		t.Fatal("active stage did not finish")
	}
	if !custody.closed || !custody.failed || p.resumeSession != nil {
		t.Fatal("resume custody remained live after disconnect")
	}
}
