// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"golang.org/x/crypto/ssh"
)

func signedRotationTransportFixture(t *testing.T, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, key ed25519.PrivateKey, changes ...func(*hostoperation.ApplicationRotationReview)) []byte {
	t.Helper()
	observation := applicationTransportReport(grant, desired, original)
	now := observation.ObservedAt
	c := grant.Configuration()
	r := c.Resources
	p := desired.Profiles()[0]
	review := hostoperation.ApplicationRotationReview{Schema: "ApplicationRotationReviewV1", Account: "owner@example.invalid", Environment: c.Control.Environment, OperationID: "op-aaaaaaaaaaaaaaaa", ApplyOperationID: original.Profiles[0].Identity.OperationID, ApplyCompletionSHA256: strings.Repeat("1", 64), EnrollmentSHA256: strings.Repeat("2", 64), Profile: p.Name, ActiveUser: p.User, StandbyUser: p.StandbyUser, Secret: p.Secret, SecretMetadataSHA256: strings.Repeat("3", 64), ProtectionSHA256: strings.Repeat("4", 64), Observation: observation, CreatedAt: now, ValidUntil: now.Add(10 * time.Minute)}
	if len(changes) == 1 {
		changes[0](&review)
	}
	reviewRaw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest := bootstrapDigest(reviewRaw)
	acquired := now.Add(-time.Second)
	lease, approved := acquired.Add(5*time.Minute), review.ValidUntil
	approval := strings.Repeat("d", 64)
	lock := []byte(fmt.Sprintf(`{"schema":"ctrldb.ctrlboard.dev/lock/v2","project":"%s","environment":"%s","state":"held","workflowId":"%s","operationId":"%s","planId":"plan-%s","planV1Hash":"%s","planDocumentSha256":"%s","contractHash":"%s","envelopeSha256":"%s","envelopeBindingSha256":"%s","acquisitionId":"%s","holder":{"account":"%s","workstationId":"ws-22222222222222222222222222222222","hostname":"example-workstation","pid":123,"sessionId":"33333333333333333333333333333333"},"acquiredAt":"%s","heartbeatAt":"%s","leaseUntil":"%s","authorizationValidUntil":"%s","excludesHostAutomations":true,"readers":[],"client":{"schema":"ctrldb.ctrlboard.dev/lock-client/v1","heartbeatSequence":1},"cliVersion":"v0.0.0-test","recordSha256":""}`,
		r.Project, review.Environment, domain.ApplicationRotationWorkflowID, review.OperationID, digest[:16], strings.Repeat("a", 64), digest, strings.Repeat("c", 64), approval, strings.Repeat("e", 64), strings.Repeat("1", 32), review.Account, acquired.Format(time.RFC3339Nano), acquired.Format(time.RFC3339Nano), lease.Format(time.RFC3339Nano), approved.Format(time.RFC3339Nano)))
	lock = bytes.Replace(lock, []byte(`"recordSha256":""`), []byte(`"recordSha256":"`+bootstrapDigest(lock)+`"`), 1)
	held, err := hostlock.ParseHeld(lock, r.Project, review.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	request := hostoperation.ApplicationRotationRequest{Schema: "HostApplicationRotationRequestV1", Review: review, ApprovalSHA256: approval, AcquisitionSHA256: held.AcquisitionSHA256(), Lock: lock, LockGeneration: "999", IssuedAt: now, ValidUntil: now.Add(30 * time.Second)}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostoperation.ParseApplicationRotationRequest(raw, now); err != nil {
		t.Fatal("invalid rotation fixture", err)
	}
	return signRotationTransportRequest(t, key, request)
}

type rotationSSHPeer struct {
	calls    atomic.Int32
	requests atomic.Int32
	command  chan string
	entered  chan struct{}
}

func rotationSSHFixture(t *testing.T, grant *hostoperation.SignedBootAuthorization, key ed25519.PrivateKey, fault string) (net.Conn, Request, *rotationSSHPeer) {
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
	peer := &rotationSSHPeer{command: make(chan string, 1), entered: make(chan struct{})}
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
				lifecycle := strings.Contains(command.Command, "run-application-rotation-lifecycle-session --stack")
				code := serveRotationSSHFixture(ch, key, fault, peer, lifecycle)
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
			t.Error("rotation SSH fixture still active")
		}
	})
	c := grant.Configuration()
	access := Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: user, ExpiresAt: time.Now().UTC().Add(time.Minute), ControlRead: &ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}}
	return conn, access, peer
}

func serveRotationSSHFixture(ch ssh.Channel, key ed25519.PrivateKey, fault string, peer *rotationSSHPeer, lifecycle bool) uint32 {
	signed, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxApplicationRotationEnvelopeBytes)
	if err != nil {
		return 1
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	var request hostoperation.ApplicationRotationRequest
	if !decodeMaintenanceTransport(signed, &envelope) || !ed25519.Verify(key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) || !decodeMaintenanceTransport(envelope.Request, &request) {
		return 1
	}
	review := request.Review
	challenge := hostoperation.ApplicationRotationChallenge{Schema: "HostApplicationRotationChallengeV1", OperationID: review.OperationID, RequestSHA256: bootstrapDigest(envelope.Request), Nonce: strings.Repeat("a", 64), IssuedAt: time.Now().UTC(), ValidUntil: request.ValidUntil}
	if lifecycle {
		challenge.Schema = "HostApplicationRotationLifecycleChallengeV1"
	}
	switch fault {
	case "lifecycle as read-only":
		challenge.Schema = "HostApplicationRotationChallengeV1"
	case "read-only as lifecycle":
		challenge.Schema = "HostApplicationRotationLifecycleChallengeV1"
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
	currentRequest := bootstrapDigest(envelope.Request)
	stage, sequence := 0, uint64(0)
	for {
		signed, err = hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxApplicationRotationCommandBytes)
		if err != nil {
			return 1
		}
		verify, allowed := hostoperation.VerifyApplicationRotationCommand, hostoperation.ApplicationRotationCommandAllowed
		if lifecycle {
			allowed = hostoperation.ApplicationRotationLifecycleCommandAllowed
		}
		command, digest, err := verify(signed, key.Public().(ed25519.PublicKey), time.Now().UTC())
		if err != nil || command.PreviousSHA256 != previous || command.Sequence != sequence+1 || command.RequestSHA256 != currentRequest || command.OperationID != review.OperationID || command.ChallengeNonce != challenge.Nonce || command.ValidUntil.After(request.ValidUntil) || !allowed(stage, command.Kind) {
			return 1
		}
		peer.calls.Add(1)
		if peer.calls.Load() == 1 {
			close(peer.entered)
		}
		if fault == "lost reply" {
			return 0
		}
		if fault == "lost publication reply" && command.Kind == "publish" || fault == "lost preparation reply" && command.Kind == "prepare" || fault == "lost scheduling reply" && command.Kind == "schedule-grace" || fault == "lost retirement reply" && command.Kind == "retire-now" {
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
			var next hostoperation.ApplicationRotationEnvelope
			if !decodeMaintenanceTransport(command.Payload, &next) || !ed25519.Verify(key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationSigningBytes(next.Request), next.Signature) || !decodeMaintenanceTransport(next.Request, &request) {
				return 1
			}
			requestSHA = bootstrapDigest(next.Request)
			currentRequest = requestSHA
		}
		receipt, _ := json.Marshal(struct {
			Kind string `json:"kind"`
		}{command.Kind})
		result := hostoperation.ApplicationRotationCommandResult{Schema: "HostApplicationRotationCommandResultV1", OperationID: command.OperationID, RequestSHA256: requestSHA, ChallengeNonce: command.ChallengeNonce, Sequence: command.Sequence, CommandSHA256: digest, Kind: command.Kind, Receipt: receipt, CompletedAt: time.Now().UTC()}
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
		switch command.Kind {
		case "begin", "refresh", "publication", "handover", "publish":
			stage = 1
		case "recovery":
			stage = 2
		case "controller-evidence":
			stage = 3
		case "restart-acknowledgement":
			stage = 4
		case "retirement-evidence":
			stage = 5
		case "grace-delegation":
			stage = 6
		case "prepare":
			stage = 8
		case "schedule-grace", "retire-now":
			stage = 7
		}
	}
}

func signRotationTransportCommand(t *testing.T, key ed25519.PrivateKey, command hostoperation.ApplicationRotationCommand) []byte {
	t.Helper()
	raw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	schema, signing := "HostApplicationRotationCommandEnvelopeV1", hostoperation.ApplicationRotationCommandSigningBytes

	signed, err := json.Marshal(hostoperation.ApplicationRotationCommandEnvelope{Schema: schema, Command: raw, Signature: ed25519.Sign(key, signing(raw))})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
func validateRotationFixture(_ context.Context, result hostoperation.ApplicationRotationCommandResult) error {
	var receipt struct {
		Kind string `json:"kind"`
	}
	if !decodeMaintenanceTransport(result.Receipt, &receipt) || receipt.Kind != result.Kind {
		return errApplicationRotation
	}
	// Mutation of this detached receipt must not change the stored result hash.
	result.Receipt[0] = 'x'
	return nil
}

func TestApplicationRotationSSHSessionCompletesBoundSequenceAndSignedFinish(t *testing.T) {
	for _, fault := range []string{"", "finish exit", "finish bytes"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key)
			conn, access, peer := rotationSSHFixture(t, grant, key, fault)
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			expected := "/ctrldb-agent run-application-rotation-session --stack " + access.Stack + " --session-key-sha256 " + access.SessionKeySHA256
			if command := <-peer.command; !strings.HasSuffix(command, expected) || !strings.Contains(command, "/ctrldb-agent control-read --target ") {
				t.Fatal("wrong rotation SSH command")
			}
			for _, kind := range []string{"begin", "recovery", "controller-evidence", "revalidate", "finish"} {
				var payload []byte
				if kind == "controller-evidence" {
					payload = []byte(`{"fixture":true}`)
				}
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					t.Fatal(kind, err)
				}
				raw := signRotationTransportCommand(t, key, command)
				if kind == "finish" {
					if err := session.Finish(context.Background(), raw); (err == nil) != (fault == "") {
						t.Fatal("finish decision", err)
					}
					continue
				}
				result, err := session.Exchange(context.Background(), raw, validateRotationFixture)
				if err != nil || result.Kind != kind || result.Receipt[0] != '{' {
					t.Fatal("bound exchange", kind, err)
				}
			}
			if peer.calls.Load() != 5 {
				t.Fatal("unexpected command count")
			}
			if _, err := session.DraftCommand("finish", nil, challenge.ValidUntil); err == nil {
				t.Fatal("completed transport revived")
			}
		})
	}
}

func TestApplicationRotationSSHSessionRefusesAlteredChallengeOrReplyWithoutRetry(t *testing.T) {
	for _, fault := range []string{"challenge mode", "result mode", "challenge request", "challenge nonce", "challenge expiry", "challenge future", "challenge unknown", "result request", "result command", "result sequence", "result nonce", "result kind", "result future", "result unknown", "result receipt", "lost reply"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			conn, access, peer := rotationSSHFixture(t, grant, key, fault)
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signedRotationTransportFixture(t, grant, desired, original, key))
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
			raw := signRotationTransportCommand(t, key, command)
			result, err := session.Exchange(context.Background(), raw, validateRotationFixture)
			if err == nil || result.Schema != "" {
				t.Fatal("unverified result accepted")
			}
			if _, err := session.Exchange(context.Background(), raw, validateRotationFixture); err == nil || peer.calls.Load() != 1 {
				t.Fatal("failed command retried")
			}
		})
	}
}

func TestApplicationRotationSSHSessionRejectsInvalidCommandBeforeSending(t *testing.T) {
	for _, fault := range []string{"signature", "wrong chain", "wrong sequence", "wrong request", "skip stage", "payload", "nil validator", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			conn, access, peer := rotationSSHFixture(t, grant, key, "")
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signedRotationTransportFixture(t, grant, desired, original, key))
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
			validator := validateRotationFixture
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
			raw := signRotationTransportCommand(t, key, command)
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

func TestApplicationRotationSSHSessionCloseAndCancellationInterruptExchange(t *testing.T) {
	for _, fault := range []string{"close", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			conn, access, peer := rotationSSHFixture(t, grant, key, "stalled reply")
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signedRotationTransportFixture(t, grant, desired, original, key))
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
			raw := signRotationTransportCommand(t, key, command)
			go func() { _, err := session.Exchange(ctx, raw, validateRotationFixture); done <- err }()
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

func rotationTransportRequest(t *testing.T, signed []byte) (hostoperation.ApplicationRotationEnvelope, hostoperation.ApplicationRotationRequest) {
	t.Helper()
	var envelope hostoperation.ApplicationRotationEnvelope
	var request hostoperation.ApplicationRotationRequest
	if !decodeMaintenanceTransport(signed, &envelope) || !decodeMaintenanceTransport(envelope.Request, &request) {
		t.Fatal("request fixture")
	}
	return envelope, request
}
func signRotationTransportRequest(t *testing.T, key ed25519.PrivateKey, request hostoperation.ApplicationRotationRequest) []byte {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(hostoperation.ApplicationRotationEnvelope{Schema: "HostApplicationRotationEnvelopeV1", Request: raw, Signature: ed25519.Sign(key, hostoperation.ApplicationRotationSigningBytes(raw))})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestApplicationRotationSSHSessionRefreshAndIdleExpiryAreBounded(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle expiry", true: "signed refresh"}[refresh], func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			_, request := rotationTransportRequest(t, signedRotationTransportFixture(t, grant, desired, original, key))
			oldUntil := time.Now().UTC().Add(time.Second)
			request.ValidUntil = oldUntil
			signed := signRotationTransportRequest(t, key, request)
			conn, access, peer := rotationSSHFixture(t, grant, key, "")
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			if refresh {
				command, err := session.DraftCommand("begin", nil, oldUntil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
					t.Fatal(err)
				}
				next := request
				next.IssuedAt, next.ValidUntil = time.Now().UTC(), oldUntil.Add(3*time.Second)
				command, err = session.DraftCommand("refresh", signRotationTransportRequest(t, key, next), oldUntil)
				if err != nil {
					t.Fatal(err)
				}
				result, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture)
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
				kind, until = "recovery", oldUntil.Add(3*time.Second)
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
			if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil || peer.calls.Load() != 3 {
				t.Fatal("refreshed exchange failed", err)
			}
		})
	}
}

func TestApplicationRotationSSHSessionRefusesForeignAdmissionBeforeSSH(t *testing.T) {
	for _, fault := range []string{"signature", "control target", "release", "stack", "key pin", "expired"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			conn, access, peer := rotationSSHFixture(t, grant, key, "")
			signed := signedRotationTransportFixture(t, grant, desired, original, key)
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
			if session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed); err == nil || session != nil || peer.requests.Load() != 0 || peer.calls.Load() != 0 {
				t.Fatal("foreign admission dispatched SSH")
			}
		})
	}
}

func TestApplicationRotationSSHSessionCloseCancelsReceiptValidation(t *testing.T) {
	grant, desired, original, key := applicationTransportKeyFixture(t)
	conn, access, _ := rotationSSHFixture(t, grant, key, "")
	session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signedRotationTransportFixture(t, grant, desired, original, key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	challenge, _ := session.Challenge()
	command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	raw := signRotationTransportCommand(t, key, command)
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := session.Exchange(context.Background(), raw, func(ctx context.Context, _ hostoperation.ApplicationRotationCommandResult) error {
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

func TestApplicationRotationSSHSessionSnapshotsCallerInputs(t *testing.T) {
	grant, desired, original, key := applicationTransportKeyFixture(t)
	conn, access, _ := rotationSSHFixture(t, grant, key, "")
	signed := signedRotationTransportFixture(t, grant, desired, original, key)
	_, request := rotationTransportRequest(t, signed)
	public := key.Public().(ed25519.PublicKey)
	session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, public, signed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	signed[0] = 'x'
	public[0] ^= 1
	access.ControlRead.InstanceID = "999"
	original.Profiles[0].Identity.UserID = strings.Repeat("f", 32)
	challenge, _ := session.Challenge()
	command, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
		t.Fatal("caller mutation changed pinned inputs", err)
	}
	next := request
	next.IssuedAt = time.Now().UTC()
	next.ValidUntil = next.ValidUntil.Add(time.Second)
	command, err = session.DraftCommand("refresh", signRotationTransportRequest(t, key, next), request.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
		t.Fatal("caller original receipt changed renewal", err)
	}
}

func TestApplicationRotationSSHSessionRefreshRejectsForeignContinuityAndOldReply(t *testing.T) {
	for _, fault := range []string{"foreign generation", "foreign signature", "refresh old request"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			conn, access, peer := rotationSSHFixture(t, grant, key, fault)
			signed := signedRotationTransportFixture(t, grant, desired, original, key)
			_, request := rotationTransportRequest(t, signed)
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			command, err := session.DraftCommand("begin", nil, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
				t.Fatal(err)
			}
			next := request
			next.IssuedAt = time.Now().UTC()
			next.ValidUntil = next.ValidUntil.Add(time.Second)
			if fault == "foreign generation" {
				next.LockGeneration = "1000"
			}
			payload := signRotationTransportRequest(t, key, next)
			if fault == "foreign signature" {
				payload[len(payload)-3] ^= 1
			}
			command, err = session.DraftCommand("refresh", payload, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err == nil {
				t.Fatal("foreign refresh accepted")
			}
			expected := int32(1)
			if fault == "refresh old request" {
				expected = 2
			}
			if peer.calls.Load() != expected {
				t.Fatal("invalid refresh reached host", peer.calls.Load())
			}
			if _, err := session.DraftCommand("recovery", nil, request.ValidUntil); err == nil {
				t.Fatal("failed refresh revived")
			}
		})
	}
}

func TestApplicationRotationSSHSessionRejectsForeignOriginalHistory(t *testing.T) {
	for _, fault := range []string{"receipt", "uuid", "desired", "apply", "report-uuid", "report-resource", "standby-busy"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key, func(v *hostoperation.ApplicationRotationReview) {
				switch fault {
				case "apply":
					v.ApplyOperationID = "op-bbbbbbbbbbbbbbbb"
				case "report-uuid":
					v.Observation.Pairs[0].A.UserID = strings.Repeat("f", 32)
				case "report-resource":
					v.Observation.Resources.InstanceID = "999"
				case "standby-busy":
					v.Observation.Pairs[0].ConnectionsB.Idle = 1
				}
			})
			switch fault {
			case "receipt":
				original.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "uuid":
				original.Profiles[0].Identity.UserID = strings.Repeat("f", 32)
			case "desired":
				desired = host.AccessConfiguration{}
			}
			conn, access, peer := rotationSSHFixture(t, grant, key, "")
			if got, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed); err == nil || got != nil || peer.requests.Load() != 0 {
				t.Fatal("foreign original history reached SSH")
			}
		})
	}
}

func TestApplicationRotationSSHSessionRefreshRequiresNewRecovery(t *testing.T) {
	grant, desired, original, key := applicationTransportKeyFixture(t)
	conn, access, peer := rotationSSHFixture(t, grant, key, "")
	signed := signedRotationTransportFixture(t, grant, desired, original, key)
	_, request := rotationTransportRequest(t, signed)
	session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	for _, kind := range []string{"begin", "recovery", "controller-evidence", "refresh"} {
		var payload []byte
		if kind == "controller-evidence" {
			payload = []byte("{}")
		}
		if kind == "refresh" {
			next := request
			next.IssuedAt = time.Now().UTC()
			next.ValidUntil = next.ValidUntil.Add(time.Second)
			payload = signRotationTransportRequest(t, key, next)
		}
		command, err := session.DraftCommand(kind, payload, request.ValidUntil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := session.DraftCommand("controller-evidence", []byte("{}"), request.ValidUntil); err == nil || peer.calls.Load() != 4 {
		t.Fatal("refresh allowed stale recovery evidence")
	}
}

func TestApplicationRotationSSHSessionPublicationUsesSignedSequence(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(fmt.Sprint(v2), func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key, func(r *hostoperation.ApplicationRotationReview) {
				if !v2 {
					return
				}
				r.Schema = "ApplicationRotationReviewV2"
				r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 30, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
			})
			conn, access, peer := rotationSSHFixture(t, grant, key, "")
			session, err := OpenApplicationRotation(context.Background(), conn, access, grant, desired, original, key.Public().(ed25519.PublicKey), signed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			begin, err := session.DraftCommand("begin", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = session.Exchange(context.Background(), signRotationTransportCommand(t, key, begin), validateRotationFixture); err != nil {
				t.Fatal(err)
			}
			publication, err := session.DraftCommand("publication", nil, challenge.ValidUntil)
			if !v2 {
				if err == nil || peer.calls.Load() != 1 {
					t.Fatal("V1 publication transmitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, publication), validateRotationFixture)
			if err != nil || result.Kind != "publication" || peer.calls.Load() != 2 {
				t.Fatal("signed publication read failed", err)
			}
			for _, kind := range []string{"restart-acknowledgement", "handover"} {
				var payload []byte
				if kind == "restart-acknowledgement" {
					payload = []byte("{}")
				}
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Exchange(context.Background(), signRotationTransportCommand(t, key, command), validateRotationFixture); err != nil {
					t.Fatal(kind, err)
				}
			}
			if peer.calls.Load() != 4 {
				t.Fatal("handover chain missing")
			}
			finish, err := session.DraftCommand("finish", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if session.Finish(context.Background(), signRotationTransportCommand(t, key, finish)) != nil {
				t.Fatal("signed finish")
			}
		})
	}
}

func TestApplicationRotationImmediateRetirementSSHRouteIsolation(t *testing.T) {
	for _, fault := range []string{"none", "v1", "read-only", "lifecycle as read-only", "read-only as lifecycle", "replay", "phase-reset", "payload", "invalid-result", "lost retirement reply"} {
		t.Run(fault, func(t *testing.T) {
			grant, desired, original, key := applicationTransportKeyFixture(t)
			signed := signedRotationTransportFixture(t, grant, desired, original, key, func(r *hostoperation.ApplicationRotationReview) {
				if fault != "v1" {
					r.Schema = "ApplicationRotationReviewV2"
					r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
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
					if fault == "invalid-result" && kind == "retire-now" {
						return errApplicationRotation
					}
					return validateRotationFixture(ctx, r)
				})
				return err
			}
			for _, kind := range []string{"begin", "recovery", "retirement-evidence"} {
				var payload []byte
				if kind == "retirement-evidence" {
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
			err = send("retire-now", payload)
			want := fault == "none" || fault == "replay" || fault == "phase-reset"
			if (err == nil) != want {
				t.Fatal("schedule transport decision", err)
			}
			if !want {
				calls := int32(3)
				if fault == "invalid-result" || fault == "lost retirement reply" {
					calls++
				}
				if peer.calls.Load() != calls || send("retire-now", nil) == nil || peer.calls.Load() != calls {
					t.Fatal("refused scheduling sent or retried")
				}
				return
			}
			if fault != "none" {
				kind := "retire-now"
				if fault == "phase-reset" {
					kind = "recovery"
				}
				if send(kind, nil) == nil || peer.calls.Load() != 4 {
					t.Fatal("terminal schedule reused")
				}
			} else if send("finish", nil) != nil || peer.calls.Load() != 5 {
				t.Fatal("lifecycle signed closure")
			}
		})
	}
}
