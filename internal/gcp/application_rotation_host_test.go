// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func rotationHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func rotationHostUserReport(grant *hostoperation.SignedBootAuthorization, d host.AccessConfiguration, r hostoperation.AccessReceipt) hostoperation.ApplicationUsersObservation {
	now := time.Now().UTC()
	raw, _ := json.Marshal(r)
	o := hostoperation.ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: grant.SHA256(), ConfigurationSHA256: d.SHA256(), OriginalReceiptSHA256: backupHash(raw), Resources: grant.Configuration().Resources, ObservedAt: now, ValidUntil: now.Add(10 * time.Second), Pairs: []hostoperation.ApplicationPairObservation{}}
	for _, p := range r.Profiles {
		a, b := p.Identity, p.Standby
		a.ObservedAt = now
		b.ObservedAt = now
		count := func(user string) hostmongo.ApplicationConnections {
			return hostmongo.ApplicationConnections{ReplicaSet: grant.Configuration().ReplicaSet, Node: grant.Configuration().MemberDNS, User: user, AuthDB: "admin", StartedAt: now, ObservedAt: now}
		}
		o.Pairs = append(o.Pairs, hostoperation.ApplicationPairObservation{Profile: p.Profile, OriginalA: p.Identity, OriginalB: p.Standby, A: a, B: b, ConnectionsA: count(a.User), ConnectionsB: count(b.User)})
	}
	return o
}
func signedApplicationRotationHostFixture(t *testing.T, h *ApplicationHistory, key ed25519.PrivateKey, changes ...func(*hostoperation.ApplicationRotationReview)) []byte {
	grant, original := h.grant, h.receipt
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Helper()
	observation := rotationHostUserReport(grant, desired, original)
	now := observation.ObservedAt
	c := grant.Configuration()
	r := c.Resources
	p := desired.Profiles()[0]
	review := hostoperation.ApplicationRotationReview{Schema: "ApplicationRotationReviewV1", Account: h.source.inputs.Account, Environment: c.Control.Environment, OperationID: "op-aaaaaaaaaaaaaaaa", ApplyOperationID: original.Profiles[0].Identity.OperationID, ApplyCompletionSHA256: backupHash(h.source.files["deployment-storage-admission-"+h.source.approval.Scope().OperationID+".deployment-terminal-result.json"]), EnrollmentSHA256: backupHash(h.source.files["deployment-host-enrollment-"+h.source.approval.Scope().OperationID+".receipt.json"]), Profile: p.Name, ActiveUser: p.User, StandbyUser: p.StandbyUser, Secret: p.Secret, SecretMetadataSHA256: strings.Repeat("3", 64), ProtectionSHA256: strings.Repeat("4", 64), Observation: observation, CreatedAt: now, ValidUntil: now.Add(10 * time.Minute)}
	if len(changes) == 1 {
		changes[0](&review)
	}
	reviewRaw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest := backupHash(reviewRaw)
	acquired := now.Add(-time.Second)
	lease, approved := acquired.Add(5*time.Minute), review.ValidUntil
	approval := strings.Repeat("d", 64)
	lock := []byte(fmt.Sprintf(`{"schema":"ctrldb.ctrlboard.dev/lock/v2","project":"%s","environment":"%s","state":"held","workflowId":"%s","operationId":"%s","planId":"plan-%s","planV1Hash":"%s","planDocumentSha256":"%s","contractHash":"%s","envelopeSha256":"%s","envelopeBindingSha256":"%s","acquisitionId":"%s","holder":{"account":"%s","workstationId":"ws-22222222222222222222222222222222","hostname":"example-workstation","pid":123,"sessionId":"33333333333333333333333333333333"},"acquiredAt":"%s","heartbeatAt":"%s","leaseUntil":"%s","authorizationValidUntil":"%s","excludesHostAutomations":true,"readers":[],"client":{"schema":"ctrldb.ctrlboard.dev/lock-client/v1","heartbeatSequence":1},"cliVersion":"v0.0.0-test","recordSha256":""}`,
		r.Project, review.Environment, domain.ApplicationRotationWorkflowID, review.OperationID, digest[:16], strings.Repeat("a", 64), digest, strings.Repeat("c", 64), approval, strings.Repeat("e", 64), strings.Repeat("1", 32), review.Account, acquired.Format(time.RFC3339Nano), acquired.Format(time.RFC3339Nano), lease.Format(time.RFC3339Nano), approved.Format(time.RFC3339Nano)))
	lock = bytes.Replace(lock, []byte(`"recordSha256":""`), []byte(`"recordSha256":"`+backupHash(lock)+`"`), 1)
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
	return signRotationHostRequest(t, key, request)
}

type rotationHostSSHPeer struct {
	calls    atomic.Int32
	requests atomic.Int32
	command  chan string
	entered  chan struct{}
	recovery func(hostoperation.ApplicationRotationCommand, hostoperation.ApplicationRotationRequest) []byte
}

func rotationHostSSHFixture(t *testing.T, grant *hostoperation.SignedBootAuthorization, key ed25519.PrivateKey, fault string, recovery ...func(hostoperation.ApplicationRotationCommand, hostoperation.ApplicationRotationRequest) []byte) (net.Conn, hosttransport.Request, *rotationHostSSHPeer) {
	t.Helper()
	hostKey, user := rotationHostSigner(t), rotationHostSigner(t)
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errApplicationHistory
		}
		return nil, nil
	}}
	config.AddHostKey(hostKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &rotationHostSSHPeer{command: make(chan string, 1), entered: make(chan struct{})}
	if len(recovery) == 1 {
		peer.recovery = recovery[0]
	}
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
				code := serveRotationHostSSHFixture(ch, key, fault, peer, lifecycle)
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
	access := hosttransport.Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: grant.SessionKeySHA256(), HostKey: hostKey.PublicKey(), Signer: user, ExpiresAt: time.Now().UTC().Add(time.Minute), ControlRead: &hosttransport.ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}}
	return conn, access, peer
}

func serveRotationHostSSHFixture(ch ssh.Channel, key ed25519.PrivateKey, fault string, peer *rotationHostSSHPeer, lifecycle bool) uint32 {
	signed, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxApplicationRotationEnvelopeBytes)
	if err != nil {
		return 1
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	var request hostoperation.ApplicationRotationRequest
	if !canonicalGrowthRecord(signed, &envelope) || !ed25519.Verify(key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) || !canonicalGrowthRecord(envelope.Request, &request) {
		return 1
	}
	review := request.Review
	challenge := hostoperation.ApplicationRotationChallenge{Schema: "HostApplicationRotationChallengeV1", OperationID: review.OperationID, RequestSHA256: backupHash(envelope.Request), Nonce: strings.Repeat("a", 64), IssuedAt: time.Now().UTC(), ValidUntil: request.ValidUntil}
	if lifecycle {
		challenge.Schema = "HostApplicationRotationLifecycleChallengeV1"
	}
	raw, _ := json.Marshal(challenge)
	if hostoperation.WriteMaintenanceMessage(ch, raw, 4096) != nil {
		return 1
	}
	previous := backupHash(raw)
	currentRequest := backupHash(envelope.Request)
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
		if fault == "stalled reply" {
			_, _ = io.Copy(io.Discard, ch)
			return 1
		}
		if command.Kind == "finish" {
			return 0
		}
		requestSHA := command.RequestSHA256
		if command.Kind == "refresh" {
			var next hostoperation.ApplicationRotationEnvelope
			if !canonicalGrowthRecord(command.Payload, &next) || !ed25519.Verify(key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationSigningBytes(next.Request), next.Signature) || !canonicalGrowthRecord(next.Request, &request) {
				return 1
			}
			requestSHA = backupHash(next.Request)
			currentRequest = requestSHA
		}
		receipt, _ := json.Marshal(struct {
			Kind string `json:"kind"`
		}{command.Kind})
		if (command.Kind == "publish" || command.Kind == "prepare" || command.Kind == "recovery" || command.Kind == "publication" || command.Kind == "restart-acknowledgement" || command.Kind == "handover" || command.Kind == "retirement-evidence" || command.Kind == "grace-delegation" || command.Kind == "schedule-grace" || command.Kind == "retire-now") && peer.recovery != nil {
			receipt = peer.recovery(command, request)
		}
		if command.Kind == "retire-now" && fault == "retire-now-lost" || command.Kind == "schedule-grace" && fault == "grace-schedule-lost" || command.Kind == "prepare" && fault == "prepare-lost" || command.Kind == "publish" && fault == "publish-lost" {
			return 0
		}
		result := hostoperation.ApplicationRotationCommandResult{Schema: "HostApplicationRotationCommandResultV1", OperationID: command.OperationID, RequestSHA256: requestSHA, ChallengeNonce: command.ChallengeNonce, Sequence: command.Sequence, CommandSHA256: digest, Kind: command.Kind, Receipt: receipt, CompletedAt: time.Now().UTC()}
		raw, _ = json.Marshal(result)
		if hostoperation.WriteMaintenanceMessage(ch, raw, hostoperation.ApplicationRotationResultLimit(command.Kind)) != nil {
			return 1
		}
		previous, sequence = backupHash(raw), command.Sequence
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

func signRotationHostCommand(t *testing.T, key ed25519.PrivateKey, command hostoperation.ApplicationRotationCommand) []byte {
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
func validateRotationHostFixture(_ context.Context, result hostoperation.ApplicationRotationCommandResult) error {
	var receipt struct {
		Kind string `json:"kind"`
	}
	if !canonicalGrowthRecord(result.Receipt, &receipt) || receipt.Kind != result.Kind {
		return errApplicationHistory
	}
	// Mutation of this detached receipt must not change the stored result hash.
	result.Receipt[0] = 'x'
	return nil
}

func signRotationHostRequest(t *testing.T, key ed25519.PrivateKey, request hostoperation.ApplicationRotationRequest) []byte {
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

func TestOriginalApplicationRotationRetainsProviderAndHistoryBounds(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	dir, op, _, key := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"provider-refresh", "provider-refresh-profile", "provider-refresh-pin", "provider-refresh-expiry", "provider-refresh-cancel", "provider-refresh-history", "provider-refresh-close", "provider-refresh-no-readers", "none", "generic-prepare", "generic-publish", "project", "profile", "pin", "stale-pin", "stale-profile", "connect", "after-project", "command-project", "post-command-project", "changed-before", "changed-between", "changed-after-command", "callback-change", "snapshot-input", "short-pin", "short-profile", "command-expiry", "wrong-completion", "wrong-enrollment", "wrong-account", "close-exchange", "cancel-exchange", "close-validation", "idle-expiry", "renew-provider-bound", "clock-reversal", "command-clock-expiry"} {
		t.Run(fault, func(t *testing.T) {
			peerFault := ""
			if fault == "close-exchange" || fault == "cancel-exchange" {
				peerFault = "stalled reply"
			}
			conn, access, peer := rotationHostSSHFixture(t, h.grant, key, peerFault)
			public := key.Public().(ed25519.PublicKey)
			signed := signedApplicationRotationHostFixture(t, h, key, func(v *hostoperation.ApplicationRotationReview) {
				switch fault {
				case "wrong-completion":
					v.ApplyCompletionSHA256 = strings.Repeat("f", 64)
				case "wrong-enrollment":
					v.EnrollmentSHA256 = strings.Repeat("f", 64)
				case "wrong-account":
					v.Account = "foreign@example.invalid"
				}
			})
			file := "host-admission-" + op + ".protection.access.verified.json"
			old := h.source.files[file]
			change := func() {
				if err := os.WriteFile(filepath.Join(dir.Path(), file), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			defer func() {
				if err := os.WriteFile(filepath.Join(dir.Path(), file), old, 0600); err != nil {
					t.Error(err)
				}
			}()
			if fault == "changed-before" {
				change()
			}
			calls, connections := 0, 0
			refreshing := false
			refreshEntered := make(chan struct{})
			refreshCtx, cancelRefresh := context.WithCancel(context.Background())
			defer cancelRefresh()
			var override time.Time
			reads := growthGuestReads{
				identity: func(ctx context.Context) (string, error) {
					calls++
					if fault == "project" || fault == "after-project" && calls == 2 || fault == "command-project" && calls == 3 || fault == "post-command-project" && calls == 4 {
						return "999", nil
					}
					if fault == "changed-after-command" && calls == 4 {
						change()
					}
					if fault == "command-clock-expiry" && calls == 4 {
						override = time.Now().UTC().Add(time.Second)
					}
					if fault == "command-expiry" && calls == 4 {
						<-ctx.Done()
						return "", ctx.Err()
					}
					if fault == "snapshot-input" && calls == 1 {
						access.ControlRead.InstanceID = "999"
						public[0] ^= 1
						signed[0] = 'x'
					}
					return h.source.number, nil
				},
				profile: func(ctx context.Context) (OSLoginIdentity, error) {
					if refreshing && fault == "provider-refresh-close" {
						close(refreshEntered)
						<-ctx.Done()
						return OSLoginIdentity{}, ctx.Err()
					}
					at := time.Now().UTC()
					user := access.User
					until := access.ExpiresAt
					if fault == "profile" {
						user = "foreign"
					}
					if fault == "stale-profile" {
						at = at.Add(-time.Minute)
					}
					if fault == "short-profile" {
						until = at.Add(5 * time.Second)
					}
					if strings.HasPrefix(fault, "provider-refresh") {
						until = at.Add(5 * time.Second)
						if refreshing {
							until = at.Add(time.Minute)
							if fault == "provider-refresh-profile" {
								user = "foreign"
							}
							if fault == "provider-refresh-expiry" {
								override = at.Add(10 * time.Second)
							}
							if fault == "provider-refresh-cancel" {
								cancelRefresh()
							}
						}
					}
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: user, digest: backupHash([]byte("profile")), observedAt: at, validUntil: until}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					hostKey := access.HostKey
					until := access.ExpiresAt
					if fault == "pin" {
						hostKey = access.Signer.PublicKey()
					}
					if fault == "stale-pin" {
						at = at.Add(-time.Minute)
					}
					if fault == "short-pin" || fault == "renew-provider-bound" {
						until = at.Add(5 * time.Second)
					}
					if fault == "idle-expiry" {
						until = at.Add(time.Second)
					}
					if strings.HasPrefix(fault, "provider-refresh") {
						until = at.Add(5 * time.Second)
						if refreshing {
							until = at.Add(time.Minute)
							if fault == "provider-refresh-pin" {
								hostKey = access.Signer.PublicKey()
							}
							if fault == "provider-refresh-history" {
								change()
							}
						}
					}
					return BootstrapHostKeyObservation{target: target, public: hostKey.Marshal(), observedAt: at, validUntil: until}, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect" {
						return conn, errApplicationHistory
					}
					return conn, nil
				},
			}
			session, err := openOriginalApplicationRotation(context.Background(), h, access, public, signed, func() time.Time {
				if !override.IsZero() {
					return override
				}
				return time.Now().UTC()
			}, reads)
			admissionBad := fault == "project" || fault == "profile" || fault == "pin" || fault == "stale-pin" || fault == "stale-profile" || fault == "connect" || fault == "after-project" || fault == "changed-before" || strings.HasPrefix(fault, "wrong-")
			if admissionBad {
				if err == nil || session != nil || peer.calls.Load() != 0 {
					t.Fatal("invalid admission retained session", err)
				}
				if fault != "connect" && fault != "after-project" && connections != 0 {
					t.Fatal("invalid admission opened connection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			if fault == "clock-reversal" {
				override = time.Now().UTC().Add(-time.Second)
				if _, err := session.Challenge(); err == nil {
					t.Fatal("clock rollback retained session")
				}
				return
			}
			if fault == "changed-between" {
				change()
				if _, err := session.Challenge(); err == nil || peer.calls.Load() != 0 {
					t.Fatal("changed history retained session")
				}
				return
			}
			challenge, err := session.Challenge()
			if err != nil {
				t.Fatal(err)
			}
			bound, err := session.ValidUntil()
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(fault, "short-") && bound.After(time.Now().UTC().Add(5*time.Second)) {
				t.Fatal("provider bound extended")
			}
			if fault == "idle-expiry" {
				timer := time.NewTimer(time.Until(bound.Add(20 * time.Millisecond)))
				<-timer.C
				if _, err := session.Challenge(); err == nil || peer.calls.Load() != 0 {
					t.Fatal("expired provider pin retained idle session")
				}
				return
			}
			if strings.HasPrefix(fault, "provider-refresh") {
				beforeRequest, beforeAccess, beforeLimit := backupHash(session.state.signed), session.state.access.ExpiresAt, session.state.accessUntil
				refreshing = true
				if fault == "provider-refresh-no-readers" {
					session.state.readPin = nil
				}
				if fault == "provider-refresh-close" {
					done := make(chan error, 1)
					go func() { _, e := session.RefreshHostEvidence(refreshCtx); done <- e }()
					select {
					case <-refreshEntered:
					case <-time.After(3 * time.Second):
						t.Fatal("refresh not entered")
					}
					copy := *session
					_ = copy.Close()
					select {
					case e := <-done:
						if e == nil {
							t.Fatal("closed refresh succeeded")
						}
					case <-time.After(3 * time.Second):
						t.Fatal("close did not interrupt refresh")
					}
					if peer.calls.Load() != 0 {
						t.Fatal("refresh sent host command")
					}
					return
				}
				evidence, refreshErr := session.RefreshHostEvidence(refreshCtx)
				if fault != "provider-refresh" {
					if refreshErr == nil || evidence.SHA256() != "" || !session.state.closed || peer.calls.Load() != 0 {
						t.Fatal("invalid refresh retained custody", refreshErr)
					}
					return
				}
				if refreshErr != nil || evidence.SHA256() == "" || peer.calls.Load() != 0 {
					t.Fatal("refresh", refreshErr)
				}
				var record applicationRotationHostEvidenceRecord
				if !canonicalGrowthRecord(evidence.JSON(), &record) || record.PreviousValidUntil != bound || !record.ValidUntil.After(bound) || record.CompletedAt.Before(record.StartedAt) || record.ValidUntil.After(beforeAccess) {
					t.Fatal("bad refresh evidence")
				}
				digest := evidence.SHA256()
				clear(evidence.JSON())
				if evidence.SHA256() != digest || backupHash(session.state.signed) != beforeRequest || session.state.access.ExpiresAt != beforeAccess || session.state.accessUntil != beforeLimit {
					t.Fatal("refresh changed authority or aliased bytes")
				}
				<-time.After(time.Until(bound.Add(20 * time.Millisecond)))
				if _, err := session.Challenge(); err != nil {
					t.Fatal("old provider timer canceled refreshed session", err)
				}
				bound, err = session.ValidUntil()
				if err != nil || !bound.After(record.PreviousValidUntil) {
					t.Fatal("provider evidence did not advance", err)
				}
			}
			until := challenge.ValidUntil
			if bound.Before(until) {
				until = bound
			}
			if fault == "command-expiry" || fault == "command-clock-expiry" {
				until = time.Now().UTC().Add(500 * time.Millisecond)
			}
			command, err := session.DraftCommand("begin", nil, until)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "generic-prepare" || fault == "generic-publish" {
				command.Kind = strings.TrimPrefix(fault, "generic-")
				before := calls
				if _, err := session.Exchange(context.Background(), signRotationHostCommand(t, key, command), validateRotationHostFixture); err == nil || peer.calls.Load() != 0 || calls != before || !session.state.closed {
					t.Fatal("generic exchange reached provider or host mutation admission")
				}
				return
			}
			if fault == "close-exchange" || fault == "cancel-exchange" || fault == "close-validation" {
				caller, cancel := context.WithCancel(context.Background())
				defer cancel()
				entered := make(chan struct{})
				done := make(chan error, 1)
				go func() {
					_, err := session.Exchange(caller, signRotationHostCommand(t, key, command), func(ctx context.Context, r hostoperation.ApplicationRotationCommandResult) error {
						if fault == "close-validation" {
							close(entered)
							<-ctx.Done()
							return ctx.Err()
						}
						return validateRotationHostFixture(ctx, r)
					})
					done <- err
				}()
				wait := peer.entered
				if fault == "close-validation" {
					wait = entered
				}
				select {
				case <-wait:
				case <-time.After(3 * time.Second):
					t.Fatal("exchange did not start")
				}
				if fault == "cancel-exchange" {
					cancel()
				} else {
					copy := *session
					_ = copy.Close()
				}
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("canceled exchange succeeded")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("close did not interrupt exchange")
				}
				if _, err := session.Challenge(); err == nil || peer.calls.Load() != 1 {
					t.Fatal("closed session revived")
				}
				return
			}
			result, err := session.Exchange(context.Background(), signRotationHostCommand(t, key, command), func(ctx context.Context, r hostoperation.ApplicationRotationCommandResult) error {
				if fault == "callback-change" {
					change()
				}
				return validateRotationHostFixture(ctx, r)
			})
			commandBad := fault == "command-project" || fault == "post-command-project" || fault == "changed-after-command" || fault == "callback-change" || fault == "command-expiry" || fault == "command-clock-expiry"
			if commandBad {
				if err == nil || result.Schema != "" {
					t.Fatal("invalid command returned accepted evidence")
				}
				if _, err := session.DraftCommand("begin", nil, until); err == nil {
					t.Fatal("failed session revived")
				}
				expected := int32(1)
				if fault == "command-project" {
					expected = 0
				}
				if peer.calls.Load() != expected {
					t.Fatal("unexpected host command", peer.calls.Load())
				}
				return
			}
			if err != nil || result.Kind != "begin" {
				t.Fatal("begin", err)
			}
			if fault == "renew-provider-bound" {
				var envelope hostoperation.ApplicationRotationEnvelope
				var next hostoperation.ApplicationRotationRequest
				if !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &next) {
					t.Fatal("refresh fixture")
				}
				next.IssuedAt = time.Now().UTC()
				next.ValidUntil = next.ValidUntil.Add(time.Second)
				refresh, err := session.DraftCommand("refresh", signRotationHostRequest(t, key, next), until)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Exchange(context.Background(), signRotationHostCommand(t, key, refresh), validateRotationHostFixture); err != nil {
					t.Fatal(err)
				}
				renewed, err := session.ValidUntil()
				if err != nil || renewed != bound {
					t.Fatal("renewal extended provider bound", err)
				}
				if _, err := session.DraftCommand("recovery", nil, bound.Add(time.Second)); err == nil || peer.calls.Load() != 2 {
					t.Fatal("renewal admitted command beyond provider bound")
				}
				return
			}
			command, err = session.DraftCommand("finish", nil, until)
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Finish(context.Background(), signRotationHostCommand(t, key, command)); err != nil {
				t.Fatal("finish", err)
			}
			if _, err := session.Challenge(); err == nil || peer.calls.Load() != 2 {
				t.Fatal("finished session revived")
			}
		})
	}
	var client *ReadClient
	if got, err := client.OpenOriginalApplicationRotation(context.Background(), h, hosttransport.Request{}, nil, nil); err == nil || got != nil {
		t.Fatal("nil client accepted")
	}
}
