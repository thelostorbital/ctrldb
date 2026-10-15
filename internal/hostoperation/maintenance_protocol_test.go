// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func maintenanceProtocolFixture(t *testing.T) (*maintenanceProtocol, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Add(-time.Second)
	review := maintenanceWireFixture(t)
	review.CreatedAt, review.ValidUntil = now.Add(-time.Minute), now.Add(20*time.Minute)
	request := marshalMaintenance(t, maintenanceRequestFixture(t, review, now))
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.Chmod(root.Name(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(root, "controller-session.pub", public); err != nil {
		t.Fatal(err)
	}
	envelope := MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", request, ed25519.Sign(key, MaintenanceSigningBytes(request))}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	p, err := newMaintenanceProtocol(root, nil, "", maintenanceDigest(public), raw, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	if !noMaintenanceFence(root) || p.session != nil || p.stage != 0 {
		t.Fatal("admission envelope created a maintenance fence or session")
	}
	return p, key
}

func maintenanceProtocolCommand(p *maintenanceProtocol, kind string) MaintenanceCommand {
	return MaintenanceCommand{"HostMaintenanceCommandV1", p.request.review.OperationID, p.request.SHA256(), p.challenge.Nonce,
		p.sequence + 1, p.previous, kind, nil, time.Now().UTC(), p.request.request.ValidUntil}
}

func signMaintenanceCommand(t *testing.T, key ed25519.PrivateKey, command MaintenanceCommand) []byte {
	t.Helper()
	raw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(MaintenanceCommandEnvelope{"HostMaintenanceCommandEnvelopeV1", raw, ed25519.Sign(key, MaintenanceCommandSigningBytes(raw))})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestMaintenanceProtocolAuthenticatesOrderedPreparation(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	var called []string
	p.execute = func(ctx context.Context, command MaintenanceCommand) (any, error) {
		deadline, ok := ctx.Deadline()
		if !ok || deadline != command.ValidUntil {
			t.Fatal("host step did not inherit command expiry")
		}
		called = append(called, command.Kind)
		return struct {
			Stage string `json:"stage"`
		}{command.Kind}, nil
	}
	for _, kind := range []string{"begin", "pause-pitr", "drain-pitr", "bridge-pitr", "pitr-bytes", "route-bytes", "provider-boundary", "stop-services", "stop-engine", "finish"} {
		command := maintenanceProtocolCommand(p, kind)
		if kind == "pitr-bytes" || kind == "route-bytes" || kind == "provider-boundary" {
			// The cryptographic/order boundary authenticates exact payload
			// bytes. Concrete host methods independently validate their schema.
			command.Payload = []byte(`{"receipt":"fixture"}`)
		}
		signed := signMaintenanceCommand(t, key, command)
		result, err := p.dispatch(context.Background(), signed)
		if err != nil || result.Kind != kind || result.Sequence != command.Sequence || result.ChallengeNonce != p.challenge.Nonce ||
			result.RequestSHA256 != p.request.SHA256() || result.OperationID != p.request.review.OperationID || len(result.Receipt) == 0 {
			t.Fatal("authenticated command refused", kind, err)
		}
		raw, err := json.Marshal(result)
		if err != nil || p.previous != maintenanceDigest(raw) {
			t.Fatal("result was not bound into the next command")
		}
	}
	if len(called) != 10 || p.stage != 10 || p.failed {
		t.Fatal("preparation did not complete its exact sequence")
	}
	stop := signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "stop"))
	if _, err := p.dispatch(context.Background(), stop); err == nil || len(called) != 10 || !p.failed {
		t.Fatal("host protocol admitted an unknown VM stop command")
	}
}

func TestMaintenanceProtocolRejectsBeforeAnyHostStepAndPoisonsSession(t *testing.T) {
	for _, fault := range []string{"foreign signer", "wrong domain", "wrong nonce", "wrong request", "wrong operation", "wrong previous", "wrong sequence", "skip begin", "payload on begin", "empty payload on begin", "future", "expired", "extends request", "unknown field", "duplicate field", "trailing bytes", "changed payload", "cancelled", "replaced key", "oversized"} {
		t.Run(fault, func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			calls := 0
			p.execute = func(context.Context, MaintenanceCommand) (any, error) { calls++; return "unexpected", nil }
			command := maintenanceProtocolCommand(p, "begin")
			valid := signMaintenanceCommand(t, key, command)
			signer := key
			switch fault {
			case "foreign signer":
				_, signer, _ = ed25519.GenerateKey(rand.Reader)
			case "wrong nonce":
				command.ChallengeNonce = strings.Repeat("0", 64)
			case "wrong request":
				command.RequestSHA256 = strings.Repeat("0", 64)
			case "wrong operation":
				command.OperationID = "op-1111111111111111"
			case "wrong previous":
				command.PreviousSHA256 = strings.Repeat("0", 64)
			case "wrong sequence":
				command.Sequence++
			case "skip begin":
				command.Kind = "pause-pitr"
			case "payload on begin":
				command.Payload = []byte(`{}`)
			case "empty payload on begin":
				command.Payload = []byte{}
			case "future":
				command.IssuedAt = time.Now().UTC().Add(time.Minute)
			case "expired":
				command.ValidUntil = time.Now().UTC().Add(-time.Second)
			case "extends request":
				command.ValidUntil = p.request.request.ValidUntil.Add(time.Second)
			}
			raw := signMaintenanceCommand(t, signer, command)
			var envelope MaintenanceCommandEnvelope
			if json.Unmarshal(raw, &envelope) != nil {
				t.Fatal("fixture envelope")
			}
			switch fault {
			case "wrong domain":
				envelope.Signature = ed25519.Sign(key, MaintenanceSigningBytes(envelope.Command))
				raw, _ = json.Marshal(envelope)
			case "unknown field", "duplicate field":
				prefix := []byte(`{"unknown":1,`)
				if fault == "duplicate field" {
					prefix = []byte(`{"schema":"HostMaintenanceCommandV1",`)
				}
				envelope.Command = append(prefix, envelope.Command[1:]...)
				envelope.Signature = ed25519.Sign(key, MaintenanceCommandSigningBytes(envelope.Command))
				raw, _ = json.Marshal(envelope)
			case "trailing bytes":
				raw = append(raw, '\n')
			case "changed payload":
				envelope.Command = bytes.Replace(envelope.Command, []byte(`"payload":null`), []byte(`"payload":"e30="`), 1)
				raw, _ = json.Marshal(envelope)
			case "replaced key":
				if err := p.root.Rename("controller-session.pub", "old.pub"); err != nil {
					t.Fatal(err)
				}
				if err := writeEnrollmentFile(p.root, "controller-session.pub", p.key); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				raw = make([]byte, MaxMaintenanceCommandBytes+1)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			if result, err := p.dispatch(ctx, raw); err == nil || result.Kind != "" || calls != 0 || !p.failed {
				t.Fatal("invalid command reached a host step")
			}
			if _, err := p.dispatch(context.Background(), valid); err == nil || calls != 0 || !noMaintenanceFence(p.root) {
				t.Fatal("rejected session regained authority")
			}
		})
	}
}

func TestMaintenanceProtocolReplayFailureAndCloseNeverRetry(t *testing.T) {
	for _, fault := range []string{"replay", "host error", "cancel during host step", "close"} {
		t.Run(fault, func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			p.execute = func(context.Context, MaintenanceCommand) (any, error) {
				calls++
				if fault == "host error" {
					return nil, errors.New("ambiguous host result")
				}
				if fault == "cancel during host step" {
					cancel()
				}
				return "fixture", nil
			}
			raw := signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "begin"))
			_, err := p.dispatch(ctx, raw)
			if (fault == "replay" || fault == "close") != (err == nil) || calls != 1 {
				t.Fatal("unexpected first step result")
			}
			if fault == "close" {
				p.close()
				raw = signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "pause-pitr"))
			}
			if _, err := p.dispatch(context.Background(), raw); err == nil || calls != 1 || !p.failed {
				t.Fatal("failed, replayed or closed step was retried")
			}
		})
	}
}

func TestMaintenanceProtocolConcreteBeginRequiresLiveEnrolledHost(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	raw := signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "begin"))
	if _, err := p.dispatch(context.Background(), raw); err == nil || !p.failed || p.session != nil || !noMaintenanceFence(p.root) {
		t.Fatal("signature alone admitted an unenrolled host or created its fence")
	}
}

func TestMaintenanceProtocolRefreshKeepsOneApprovedAcquisition(t *testing.T) {
	for _, fault := range []string{"none", "unchanged request", "changed generation", "changed approval", "foreign inner signer"} {
		t.Run(fault, func(t *testing.T) {
			p, key := maintenanceProtocolFixture(t)
			calls := 0
			p.execute = func(context.Context, MaintenanceCommand) (any, error) { calls++; return "fixture", nil }
			if _, err := p.dispatch(context.Background(), signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "begin"))); err != nil {
				t.Fatal(err)
			}
			originalSHA := p.request.SHA256()
			next := p.request.request
			next.IssuedAt, next.ValidUntil = time.Now().UTC(), next.ValidUntil.Add(time.Second)
			innerSigner := key
			switch fault {
			case "unchanged request":
				next = p.request.request
			case "changed generation":
				next.LockGeneration = "1000"
			case "changed approval":
				next.ApprovalSHA256 = strings.Repeat("0", 64)
			case "foreign inner signer":
				_, innerSigner, _ = ed25519.GenerateKey(rand.Reader)
			}
			nextRaw := marshalMaintenance(t, next)
			signed, err := json.Marshal(MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", nextRaw, ed25519.Sign(innerSigner, MaintenanceSigningBytes(nextRaw))})
			if err != nil {
				t.Fatal(err)
			}
			command := maintenanceProtocolCommand(p, "refresh")
			command.Payload = signed
			result, err := p.dispatch(context.Background(), signMaintenanceCommand(t, key, command))
			if fault != "none" {
				if err == nil || calls != 1 || !p.failed {
					t.Fatal("invalid refresh reached the host")
				}
				return
			}
			if err != nil || calls != 2 || p.stage != 1 || p.sequence != 2 || p.request.SHA256() == originalSHA || result.RequestSHA256 != p.request.SHA256() {
				t.Fatal("same-acquisition refresh failed", err)
			}
			command = maintenanceProtocolCommand(p, "pause-pitr")
			command.RequestSHA256 = originalSHA
			if _, err := p.dispatch(context.Background(), signMaintenanceCommand(t, key, command)); err == nil || calls != 2 {
				t.Fatal("old request remained usable after refresh")
			}
		})
	}
}

func TestMaintenanceProtocolChallengeCannotBeReusedAcrossSessions(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	request := marshalMaintenance(t, p.request.request)
	envelope, err := json.Marshal(MaintenanceEnvelope{"HostVMMaintenanceEnvelopeV1", request, ed25519.Sign(key, MaintenanceSigningBytes(request))})
	if err != nil {
		t.Fatal(err)
	}
	other, err := newMaintenanceProtocol(p.root, nil, "", p.pin, envelope, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	calls := 0
	other.execute = func(context.Context, MaintenanceCommand) (any, error) { calls++; return "unexpected", nil }
	if p.challenge.Nonce == other.challenge.Nonce || p.previous == other.previous {
		t.Fatal("two sessions reused one challenge")
	}
	raw := signMaintenanceCommand(t, key, maintenanceProtocolCommand(p, "begin"))
	if _, err := other.dispatch(context.Background(), raw); err == nil || calls != 0 || !noMaintenanceFence(p.root) {
		t.Fatal("prior session command created a fence")
	}
}

func TestMaintenanceProtocolFailurePreservesExistingJournal(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	s, root, _, record := routeBytesJournalFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceRouteBytesName, record)
	if err != nil {
		t.Fatal(err)
	}
	s.routeBytesFile = file
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("fixture did not retain its complete journal")
	}
	// A transport rejection must revoke even an already prepared session,
	// while leaving its original, independently pinned journal untouched.
	p.session = s
	command := maintenanceProtocolCommand(p, "begin")
	command.PreviousSHA256 = strings.Repeat("0", 64)
	if _, err := p.dispatch(context.Background(), signMaintenanceCommand(t, key, command)); err == nil || !s.failed || p.session != nil {
		t.Fatal("failed protocol retained native authority")
	}
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("failed protocol changed or cleared the maintenance fence")
	}
}
