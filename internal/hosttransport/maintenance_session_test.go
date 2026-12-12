// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

type maintenanceSSHPeer struct {
	calls    atomic.Int32
	requests atomic.Int32
	command  chan string
	entered  chan struct{}
}

func maintenanceSSHFixture(t *testing.T, grant *hostoperation.SignedBootAuthorization, key ed25519.PrivateKey, fault string, resume ...bool) (net.Conn, Request, *maintenanceSSHPeer) {
	t.Helper()
	host, user := signer(t), signer(t)
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errSession
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &maintenanceSSHPeer{command: make(chan string, 1), entered: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		conn, channels, requests, err := ssh.NewServerConn(raw, config)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			if incoming.ChannelType() != "session" {
				_ = incoming.Reject(ssh.UnknownChannelType, "refused")
				continue
			}
			ch, reqs, err := incoming.Accept()
			if err != nil {
				return
			}
			for req := range reqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var command struct{ Command string }
				if ssh.Unmarshal(req.Payload, &command) != nil {
					return
				}
				peer.requests.Add(1)
				peer.command <- command.Command
				_ = req.Reply(true, nil)
				code := serveMaintenanceSSHFixture(ch, key, fault, peer, len(resume) == 1 && resume[0])
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
				_ = ch.Close()
				return
			}
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("maintenance SSH fixture still active")
		}
	})
	c := grant.Configuration()
	access := Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: user, ExpiresAt: time.Now().UTC().Add(time.Minute), ControlRead: &ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}}
	return conn, access, peer
}

func serveMaintenanceSSHFixture(ch ssh.Channel, key ed25519.PrivateKey, fault string, peer *maintenanceSSHPeer, resume bool) uint32 {
	signed, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceEnvelopeBytes)
	if err != nil {
		return 1
	}
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	if !decodeMaintenanceTransport(signed, &envelope) || !ed25519.Verify(key.Public().(ed25519.PublicKey), hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) || !decodeMaintenanceTransport(envelope.Request, &request) {
		return 1
	}
	review, err := vmmaintenance.Parse(request.Review)
	if err != nil {
		return 1
	}
	challenge := hostoperation.MaintenanceChallenge{Schema: "HostMaintenanceChallengeV1", OperationID: review.OperationID, RequestSHA256: bootstrapDigest(envelope.Request), Nonce: strings.Repeat("a", 64), IssuedAt: time.Now().UTC(), ValidUntil: request.ValidUntil}
	if resume {
		challenge.Schema = "HostMaintenanceResumeChallengeV1"
	}
	switch fault {
	case "challenge mode":
		challenge.Schema = "HostMaintenanceChallengeV1"
	case "challenge request":
		challenge.RequestSHA256 = strings.Repeat("f", 64)
	case "challenge nonce":
		challenge.Nonce = "unknown"
	case "challenge expiry":
		challenge.ValidUntil = challenge.ValidUntil.Add(time.Second)
	case "challenge future":
		challenge.IssuedAt = challenge.IssuedAt.Add(time.Minute)
	}
	raw, _ := json.Marshal(challenge)
	if fault == "challenge unknown" {
		raw = append([]byte(`{"unknown":true,`), raw[1:]...)
	}
	if hostoperation.WriteMaintenanceMessage(ch, raw, 4096) != nil {
		return 1
	}
	previous := bootstrapDigest(raw)
	stage, sequence := 0, uint64(0)
	probes := 0
	for {
		signed, err = hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceCommandBytes)
		if err != nil {
			return 1
		}
		verify, allowed := hostoperation.VerifyMaintenanceCommand, hostoperation.MaintenanceCommandAllowed
		if resume {
			verify, allowed = hostoperation.VerifyMaintenanceResumeCommand, hostoperation.MaintenanceResumeCommandAllowed
		}
		command, digest, err := verify(signed, key.Public().(ed25519.PublicKey), time.Now().UTC())
		if err != nil || command.PreviousSHA256 != previous || command.Sequence != sequence+1 || !allowed(stage, command.Kind) {
			return 1
		}
		peer.calls.Add(1)
		if peer.calls.Load() == 1 {
			close(peer.entered)
		}
		if fault == "lost reply" {
			return 0
		}
		if fault == "stalled reply" {
			_, _ = io.Copy(io.Discard, ch)
			return 1
		}
		if command.Kind == "finish" {
			if fault == "finish bytes" {
				_, _ = ch.Write([]byte("unexpected"))
			}
			if fault == "finish exit" {
				return 1
			}
			return 0
		}
		requestSHA := command.RequestSHA256
		if command.Kind == "refresh" {
			var next hostoperation.MaintenanceEnvelope
			if !decodeMaintenanceTransport(command.Payload, &next) {
				return 1
			}
			requestSHA = bootstrapDigest(next.Request)
		}
		receipt, _ := json.Marshal(struct {
			Kind string `json:"kind"`
		}{command.Kind})
		result := hostoperation.MaintenanceCommandResult{Schema: "HostMaintenanceCommandResultV1", OperationID: command.OperationID, RequestSHA256: requestSHA, ChallengeNonce: command.ChallengeNonce, Sequence: command.Sequence, CommandSHA256: digest, Kind: command.Kind, Receipt: receipt, CompletedAt: time.Now().UTC()}
		pending := false
		if resume {
			result.Schema = "HostMaintenanceResumeCommandResultV1"
			if command.Kind == "resume-recovered-health" {
				probes++
				pending = probes == 1 || fault == "always pending"
				result.Receipt = []byte(`{"pending":false,"health":{}}`)
				if pending {
					result.Receipt = []byte(`{"pending":true,"health":null}`)
				}
				if fault == "pending with health" {
					result.Receipt = []byte(`{"pending":true,"health":{}}`)
				}
				if fault == "ready without health" {
					result.Receipt = []byte(`{"pending":false,"health":null}`)
				}
			}
		}
		switch fault {
		case "result mode":
			result.Schema = "HostMaintenanceCommandResultV1"
		case "result request":
			result.RequestSHA256 = strings.Repeat("f", 64)
		case "result command":
			result.CommandSHA256 = strings.Repeat("f", 64)
		case "result sequence":
			result.Sequence++
		case "result nonce":
			result.ChallengeNonce = strings.Repeat("f", 64)
		case "result kind":
			result.Kind = "stop-engine"
		case "result future":
			result.CompletedAt = time.Now().UTC().Add(time.Minute)
		case "result receipt":
			result.Receipt = []byte(`{}`)
		case "refresh old request":
			if command.Kind == "refresh" {
				result.RequestSHA256 = command.RequestSHA256
			}
		}
		raw, _ = json.Marshal(result)
		if fault == "result unknown" {
			raw = append([]byte(`{"unknown":true,`), raw[1:]...)
		}
		if hostoperation.WriteMaintenanceMessage(ch, raw, 32768) != nil {
			return 1
		}
		previous, sequence = bootstrapDigest(raw), command.Sequence
		if command.Kind != "refresh" && !pending {
			stage++
		}
	}
}

func signMaintenanceTransportCommand(t *testing.T, key ed25519.PrivateKey, command hostoperation.MaintenanceCommand) []byte {
	t.Helper()
	raw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	schema, signing := "HostMaintenanceCommandEnvelopeV1", hostoperation.MaintenanceCommandSigningBytes
	if command.Schema == "HostMaintenanceResumeCommandV1" {
		schema, signing = "HostMaintenanceResumeCommandEnvelopeV1", hostoperation.MaintenanceResumeCommandSigningBytes
	}
	signed, err := json.Marshal(hostoperation.MaintenanceCommandEnvelope{Schema: schema, Command: raw, Signature: ed25519.Sign(key, signing(raw))})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
func validateMaintenanceFixture(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
	var receipt struct {
		Kind string `json:"kind"`
	}
	if !decodeMaintenanceTransport(result.Receipt, &receipt) || receipt.Kind != result.Kind {
		return errMaintenanceAdmission
	}
	// Mutation of this detached receipt must not change the stored result hash.
	result.Receipt[0] = 'x'
	return nil
}

func TestMaintenanceSSHSessionCompletesBoundSequenceAndSignedFinish(t *testing.T) {
	for _, fault := range []string{"", "finish exit", "finish bytes"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			signed := signedMaintenanceTransportFixture(t, grant, key)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault)
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			expected := "/ctrldb-agent run-maintenance-session --stack " + access.Stack + " --session-key-sha256 " + access.SessionKeySHA256
			if command := <-peer.command; !strings.HasSuffix(command, expected) || !strings.Contains(command, "/ctrldb-agent control-read --target ") {
				t.Fatal("wrong maintenance SSH command")
			}
			for _, kind := range []string{"begin", "pause-pitr", "drain-pitr", "bridge-pitr", "pitr-bytes", "route-bytes", "provider-boundary", "stop-services", "stop-engine", "finish"} {
				var payload []byte
				if kind == "pitr-bytes" || kind == "route-bytes" || kind == "provider-boundary" {
					payload = []byte(`{"fixture":true}`)
				}
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					t.Fatal(kind, err)
				}
				raw := signMaintenanceTransportCommand(t, key, command)
				if kind == "finish" {
					if err := session.Finish(context.Background(), raw); (err == nil) != (fault == "") {
						t.Fatal("finish decision", err)
					}
					continue
				}
				result, err := session.Exchange(context.Background(), raw, validateMaintenanceFixture)
				if err != nil || result.Kind != kind || result.Receipt[0] != '{' {
					t.Fatal("bound exchange", kind, err)
				}
			}
			if peer.calls.Load() != 10 {
				t.Fatal("unexpected command count")
			}
			if _, err := session.DraftCommand("finish", nil, challenge.ValidUntil); err == nil {
				t.Fatal("completed transport revived")
			}
		})
	}
}

func TestMaintenanceSSHSessionRefusesAlteredChallengeOrReplyWithoutRetry(t *testing.T) {
	for _, fault := range []string{"challenge request", "challenge nonce", "challenge expiry", "challenge future", "challenge unknown", "result request", "result command", "result sequence", "result nonce", "result kind", "result future", "result unknown", "result receipt", "lost reply"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault)
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key), access.ExpiresAt)
			if strings.HasPrefix(fault, "challenge") {
				if err == nil || session != nil || peer.calls.Load() != 0 {
					t.Fatal("foreign challenge admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, _ := session.Challenge()
			command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			raw := signMaintenanceTransportCommand(t, key, command)
			result, err := session.Exchange(context.Background(), raw, validateMaintenanceFixture)
			if err == nil || result.Schema != "" {
				t.Fatal("unverified result accepted")
			}
			if _, err := session.Exchange(context.Background(), raw, validateMaintenanceFixture); err == nil || peer.calls.Load() != 1 {
				t.Fatal("failed command retried")
			}
		})
	}
}

func TestMaintenanceSSHSessionRejectsInvalidCommandBeforeSending(t *testing.T) {
	for _, fault := range []string{"signature", "wrong chain", "wrong sequence", "wrong request", "skip stage", "payload", "nil validator", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, "")
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key), access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, _ := session.Challenge()
			command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validator := validateMaintenanceFixture
			switch fault {
			case "wrong chain":
				command.PreviousSHA256 = strings.Repeat("f", 64)
			case "wrong sequence":
				command.Sequence++
			case "wrong request":
				command.RequestSHA256 = strings.Repeat("f", 64)
			case "skip stage":
				command.Kind = "stop-services"
			case "payload":
				command.Payload = []byte(`{}`)
			case "nil validator":
				validator = nil
			case "canceled":
				cancel()
			}
			raw := signMaintenanceTransportCommand(t, key, command)
			if fault == "signature" {
				raw[len(raw)-3] ^= 1
			}
			if _, err := session.Exchange(ctx, raw, validator); err == nil {
				t.Fatal("invalid command accepted")
			}
			if peer.calls.Load() != 0 {
				t.Fatal("refused command reached SSH peer")
			}
			if _, err := session.DraftCommand("begin", nil, challenge.ValidUntil); err == nil {
				t.Fatal("refused session revived")
			}
		})
	}
}

func TestMaintenanceSSHSessionCloseAndCancellationInterruptExchange(t *testing.T) {
	for _, fault := range []string{"close", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, "stalled reply")
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key), access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, _ := session.Challenge()
			command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			raw := signMaintenanceTransportCommand(t, key, command)
			go func() { _, err := session.Exchange(ctx, raw, validateMaintenanceFixture); done <- err }()
			select {
			case <-peer.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("peer not entered")
			}
			if fault == "close" {
				copy := *session
				_ = copy.Close()
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("canceled exchange succeeded")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("blocked exchange retained custody")
			}
			if _, err := session.DraftCommand("begin", nil, challenge.ValidUntil); err == nil || peer.calls.Load() != 1 {
				t.Fatal("canceled copy regained authority")
			}
		})
	}
}

func maintenanceTransportRequest(t *testing.T, signed []byte) (hostoperation.MaintenanceEnvelope, hostoperation.MaintenanceRequest) {
	t.Helper()
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	if !decodeMaintenanceTransport(signed, &envelope) || !decodeMaintenanceTransport(envelope.Request, &request) {
		t.Fatal("request fixture")
	}
	return envelope, request
}
func signMaintenanceTransportRequest(t *testing.T, key ed25519.PrivateKey, request hostoperation.MaintenanceRequest) []byte {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(hostoperation.MaintenanceEnvelope{Schema: "HostVMMaintenanceEnvelopeV1", Request: raw, Signature: ed25519.Sign(key, hostoperation.MaintenanceSigningBytes(raw))})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestMaintenanceSSHSessionRefreshAndIdleExpiryAreBounded(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle expiry", true: "signed refresh"}[refresh], func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			_, request := maintenanceTransportRequest(t, signedMaintenanceTransportFixture(t, grant, key))
			oldUntil := time.Now().UTC().Add(time.Second)
			request.ValidUntil = oldUntil
			signed := signMaintenanceTransportRequest(t, key, request)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, "")
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			if refresh {
				command, err := session.DraftCommand("begin", nil, oldUntil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture); err != nil {
					t.Fatal(err)
				}
				next := request
				next.IssuedAt, next.ValidUntil = time.Now().UTC(), oldUntil.Add(3*time.Second)
				command, err = session.DraftCommand("refresh", signMaintenanceTransportRequest(t, key, next), oldUntil)
				if err != nil {
					t.Fatal(err)
				}
				result, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture)
				if err != nil {
					t.Fatal(err)
				}
				requestRaw, _ := json.Marshal(next)
				if result.RequestSHA256 != bootstrapDigest(requestRaw) {
					t.Fatal("refresh request not replaced")
				}
			}
			timer := time.NewTimer(time.Until(oldUntil.Add(75 * time.Millisecond)))
			<-timer.C
			kind, until := "begin", oldUntil
			if refresh {
				kind, until = "pause-pitr", oldUntil.Add(3*time.Second)
			}
			command, err := session.DraftCommand(kind, nil, until)
			if !refresh {
				if err == nil || peer.calls.Load() != 0 {
					t.Fatal("idle expired session retained authority")
				}
				return
			}
			if err != nil {
				t.Fatal("old timer revoked valid refresh", err)
			}
			if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture); err != nil || peer.calls.Load() != 3 {
				t.Fatal("refreshed exchange failed", err)
			}
		})
	}
}

func TestMaintenanceSSHSessionRefusesForeignAdmissionBeforeSSH(t *testing.T) {
	for _, fault := range []string{"signature", "control target", "release", "stack", "key pin", "expired"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, "")
			signed := signedMaintenanceTransportFixture(t, grant, key)
			switch fault {
			case "signature":
				signed[len(signed)-3] ^= 1
			case "control target":
				access.ControlRead.InstanceID = "999"
			case "release":
				access.ReleaseSHA256 = strings.Repeat("e", 64)
			case "stack":
				access.Stack = "/opt/foreign"
			case "key pin":
				access.SessionKeySHA256 = strings.Repeat("e", 64)
			case "expired":
				access.ExpiresAt = time.Now().UTC().Add(-time.Second)
			}
			if session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, access.ExpiresAt); err == nil || session != nil || peer.requests.Load() != 0 || peer.calls.Load() != 0 {
				t.Fatal("foreign admission dispatched SSH")
			}
		})
	}
}

func TestMaintenanceSSHSessionCloseCancelsReceiptValidation(t *testing.T) {
	grant, _, key := quiescenceGrantFixture(t)
	conn, access, _ := maintenanceSSHFixture(t, grant, key, "")
	session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key), access.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	challenge, _ := session.Challenge()
	command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	raw := signMaintenanceTransportCommand(t, key, command)
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := session.Exchange(context.Background(), raw, func(ctx context.Context, _ hostoperation.MaintenanceCommandResult) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("validator not entered")
	}
	_ = session.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closed validator accepted receipt")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close did not cancel receipt validation")
	}
}

func TestMaintenanceSSHSessionSnapshotsCallerInputs(t *testing.T) {
	grant, _, key := quiescenceGrantFixture(t)
	conn, access, _ := maintenanceSSHFixture(t, grant, key, "")
	signed := signedMaintenanceTransportFixture(t, grant, key)
	public := key.Public().(ed25519.PublicKey)
	session, err := OpenMaintenance(context.Background(), conn, access, grant, public, signed, access.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	signed[0] = 'x'
	public[0] ^= 1
	access.ControlRead.InstanceID = "999"
	challenge, _ := session.Challenge()
	command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture); err != nil {
		t.Fatal("caller mutation changed pinned inputs", err)
	}
}

func TestMaintenanceSSHSessionRefreshRejectsForeignContinuityAndOldReply(t *testing.T) {
	for _, fault := range []string{"foreign generation", "foreign signature", "refresh old request"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault)
			signed := signedMaintenanceTransportFixture(t, grant, key)
			_, request := maintenanceTransportRequest(t, signed)
			session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			command, err := session.DraftCommand("begin", nil, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture); err != nil {
				t.Fatal(err)
			}
			next := request
			next.IssuedAt = time.Now().UTC()
			next.ValidUntil = next.ValidUntil.Add(time.Second)
			if fault == "foreign generation" {
				next.LockGeneration = "1000"
			}
			payload := signMaintenanceTransportRequest(t, key, next)
			if fault == "foreign signature" {
				payload[len(payload)-3] ^= 1
			}
			command, err = session.DraftCommand("refresh", payload, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateMaintenanceFixture); err == nil {
				t.Fatal("foreign refresh accepted")
			}
			expected := int32(1)
			if fault == "refresh old request" {
				expected = 2
			}
			if peer.calls.Load() != expected {
				t.Fatal("invalid refresh reached host", peer.calls.Load())
			}
			if _, err := session.DraftCommand("pause-pitr", nil, request.ValidUntil); err == nil {
				t.Fatal("failed refresh revived")
			}
		})
	}
}

// The stream limit is checked before any connection use: it must be UTC, in
// the future and at most 30 minutes away; the login certificate itself need
// only be valid when the stream opens.
func TestMaintenanceStreamLimitIsBounded(t *testing.T) {
	grant, _, key := quiescenceGrantFixture(t)
	signed := signedMaintenanceTransportFixture(t, grant, key)
	now := time.Now().UTC()
	for name, until := range map[string]time.Time{
		"past":           now.Add(-time.Second),
		"over the limit": now.Add(vmmaintenance.MaxRestartDuration + time.Minute),
		"not UTC":        now.Add(time.Minute).In(time.FixedZone("x", 3600)),
	} {
		conn, access, _ := maintenanceSSHFixture(t, grant, key, "")
		if session, err := OpenMaintenance(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, until); err == nil || session != nil {
			t.Fatal("unbounded maintenance stream admitted:", name)
		}
	}
}
