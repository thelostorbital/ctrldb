// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

type maintenanceSessionFixture struct {
	h        *originalVMMaintenanceHistory
	approval control.DeploymentApproval
	owner    *control.DeploymentOwnership
	manager  *control.OwnershipManager
	key      ed25519.PrivateKey
	host     ssh.Signer
	access   hosttransport.Request
	clock    func() time.Time
}

func newMaintenanceSessionFixture(t *testing.T, action ...string) maintenanceSessionFixture {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, review, _, key := originalMaintenanceFixtureWithKey(t)
	if len(action) == 1 {
		review.Action = action[0]
	}
	clock := func() time.Time { return time.Now().UTC() }
	raw := growthSourceJSON(t, review)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, raw, clock())
	if err != nil {
		t.Fatal(err)
	}
	approval, manager, owner := maintenanceSessionOwner(t, h, clock)
	signer := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host, login := signer(), signer()
	cfg := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: cfg.Resources.InstanceID, Instance: cfg.Resources.InstanceName, Zone: cfg.Resources.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	access := hosttransport.Request{User: "operator", Stack: cfg.StackDirectory, ReleaseSHA256: cfg.BundleSHA256, SessionKeySHA256: b.boot.grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: login, ExpiresAt: clock().Add(10 * time.Minute).Truncate(time.Second), ControlRead: &target}
	return maintenanceSessionFixture{h, approval, owner, manager, key, host, access, clock}
}

func maintenanceSessionOwner(t *testing.T, h *originalVMMaintenanceHistory, clock func() time.Time) (control.DeploymentApproval, *control.OwnershipManager, *control.DeploymentOwnership) {
	t.Helper()
	review := h.review
	raw := growthSourceJSON(t, review)
	approval, err := control.PrepareVMMaintenanceApproval(raw, review.OperationID, review.Account, h.digest, review.Environment, clock())
	if err != nil {
		t.Fatal(err)
	}
	store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), review.Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: review.Account, WorkstationID: "ws-" + strings.Repeat("4", 32), Hostname: "maintenance-operator", PID: 4242, SessionID: strings.Repeat("5", 32)}
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: approval, Holder: holder, Directory: h.basis.source.directory, Store: store, Revalidator: &resizeAdmissionFixture{now: clock()}, CLIVersion: "v0.0.0-test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })
	owner, err := control.BindDeploymentOwnership(context.Background(), manager, approval.Scope())
	if err != nil {
		t.Fatal(err)
	}
	return approval, manager, owner
}

func (f maintenanceSessionFixture) forOperation(t *testing.T, operation string) maintenanceSessionFixture {
	t.Helper()
	review := f.h.review
	review.OperationID = operation
	h, err := readOriginalVMMaintenanceHistory(f.h.basis.source.directory, growthSourceJSON(t, review), f.clock())
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	f.approval, f.manager, f.owner = maintenanceSessionOwner(t, h, f.clock)
	return f
}

func (f maintenanceSessionFixture) reads(connect func(context.Context) (net.Conn, error)) growthGuestReads {
	return growthGuestReads{
		identity: func(context.Context) (string, error) { return f.h.basis.source.number, nil },
		profile: func(context.Context) (OSLoginIdentity, error) {
			return OSLoginIdentity{account: f.h.review.Account, project: f.h.review.Project, username: f.access.User, digest: backupHash([]byte("profile")), observedAt: f.clock(), validUntil: f.access.ExpiresAt}, nil
		},
		pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return BootstrapHostKeyObservation{target: target, public: f.host.PublicKey().Marshal(), observedAt: f.clock(), validUntil: f.access.ExpiresAt}, nil
		},
		connect: connect,
	}
}

// This is a wire/journal fixture, not native maintenance or provider evidence.
func maintenanceSessionSSH(t *testing.T, f maintenanceSessionFixture, fault string, received *atomic.Int32, resume ...bool) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	client, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("maintenance server stalled")
		}
	})
	go func() {
		defer func() { _ = server.Close() }()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(f.host)
		sshConn, channels, requests, err := ssh.NewServerConn(server, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = sshConn.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			done <- nil
			return
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = channel.Close() }()
		exec, ok := <-reqs
		var cmd struct{ Command string }
		commandName := "run-maintenance-session"
		isResume := len(resume) == 1 && resume[0]
		if isResume {
			commandName = "run-maintenance-resume-session"
		}
		if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &cmd) != nil || !strings.Contains(cmd.Command, " && /usr/bin/sudo -n -- ") || !strings.Contains(cmd.Command, " "+commandName+" --stack ") {
			done <- errors.New("wrong fixed session command")
			return
		}
		_ = exec.Reply(true, nil)
		raw, err := hostoperation.ReadMaintenanceMessage(channel, hostoperation.MaxMaintenanceEnvelopeBytes)
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if err != nil || !canonicalGrowthRecord(raw, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
			done <- errors.New("invalid admission")
			return
		}
		challenge := hostoperation.MaintenanceChallenge{Schema: "HostMaintenanceChallengeV1", OperationID: f.h.review.OperationID, RequestSHA256: backupHash(envelope.Request), Nonce: strings.Repeat("9", 64), IssuedAt: f.clock(), ValidUntil: request.ValidUntil}
		if isResume {
			challenge.Schema = "HostMaintenanceResumeChallengeV1"
		}
		challengeRaw, _ := json.Marshal(challenge)
		if err := hostoperation.WriteMaintenanceMessage(channel, challengeRaw, 4096); err != nil {
			done <- err
			return
		}
		previous := backupHash(challengeRaw)
		var drained hostmongo.PBMPITRDrainObservation
		for sequence := uint64(1); ; sequence++ {
			raw, err := hostoperation.ReadMaintenanceMessage(channel, hostoperation.MaxMaintenanceCommandBytes)
			if err != nil {
				done <- nil
				return
			}
			command, digest, err := hostoperation.VerifyMaintenanceCommand(raw, f.key.Public().(ed25519.PublicKey), f.clock())
			if err != nil || command.Sequence != sequence || command.PreviousSHA256 != previous {
				done <- errors.New("wrong signed command chain")
				return
			}
			prefix := "deployment-vm-maintenance-" + f.approval.Scope().OperationID + "-host"
			intentRaw, err := os.ReadFile(filepath.Join(f.h.basis.source.directory.Path(), fmt.Sprintf("%s.command-%06d-intent.json", prefix, sequence)))
			var intent struct{ SignedCommand []byte }
			if err != nil || json.Unmarshal(intentRaw, &intent) != nil || string(intent.SignedCommand) != string(raw) {
				done <- errors.New("command sent before durable intent")
				return
			}
			received.Add(1)
			if fault == "lost reply" {
				done <- nil
				return
			}
			if command.Kind == "finish" {
				_, err := channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				done <- err
				return
			}
			if fault == "slow begin" && command.Kind == "begin" {
				// The live host re-checks ownership and quiescence before it
				// writes the fence; its answer may outlast the admission.
				time.Sleep(1500 * time.Millisecond)
			}
			result := hostoperation.MaintenanceCommandResult{Schema: "HostMaintenanceCommandResultV1", OperationID: command.OperationID, RequestSHA256: command.RequestSHA256, ChallengeNonce: command.ChallengeNonce, Sequence: sequence, CommandSHA256: digest, Kind: command.Kind, Receipt: []byte(`{"fixture":true}`), CompletedAt: f.clock()}
			if command.Kind == "begin" {
				fence := hostoperation.MaintenanceIntent{Schema: "HostMaintenanceIntentV1", OperationID: f.h.review.OperationID, Action: f.h.review.Action, RequestSHA256: backupHash(envelope.Request), AuthorizationSHA256: f.h.basis.boot.grant.SHA256(), LockGeneration: "1000", RequestLockGeneration: request.LockGeneration, AutomationRecordsSHA256: f.h.review.ServiceEvidenceSHA256, CreatedAt: result.CompletedAt}
				if fault == "wrong begin binding" {
					fence.RequestLockGeneration = "999999"
				}
				result.Receipt, _ = json.Marshal(fence)
			}
			if command.Kind == "pause-pitr" {
				paused := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("c", 64), ConfigurationSHA256: f.h.basis.boot.storage.SHA256(), ManifestSHA256: f.h.basis.boot.grant.Configuration().ManifestSHA256, Epoch: hostmongo.Timestamp{Seconds: 10}, ClusterTime: hostmongo.Timestamp{Seconds: 11}, ObservedAt: result.CompletedAt}}
				if fault == "wrong pause binding" {
					paused.Storage.ConfigurationSHA256 = strings.Repeat("f", 64)
				}
				result.Receipt, _ = json.Marshal(paused)
			}
			if command.Kind == "drain-pitr" {
				paused := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("c", 64), ConfigurationSHA256: f.h.basis.boot.storage.SHA256(), ManifestSHA256: f.h.basis.boot.grant.Configuration().ManifestSHA256, Epoch: hostmongo.Timestamp{Seconds: 10}, ClusterTime: hostmongo.Timestamp{Seconds: 11}, ObservedAt: result.CompletedAt}}
				drained = maintenanceDrainFixture(paused, f.h.basis.boot.grant.Configuration().ReplicaSet, result.CompletedAt)
				if fault == "wrong drain binding" {
					drained.Paused.Storage.Epoch.Seconds++
				}
				result.Receipt, _ = json.Marshal(drained)
			}
			if command.Kind == "bridge-pitr" {
				input := maintenanceBridgeFixture(drained, result.CompletedAt)
				if fault == "wrong bridge binding" {
					input.Window.IndexSHA256 = strings.Repeat("b", 64)
				}
				result.Receipt, _ = json.Marshal(input)
			}
			if command.Kind == "pitr-bytes" || command.Kind == "route-bytes" || command.Kind == "provider-boundary" {
				result.Receipt = []byte(`{"sha256":"` + strings.Repeat("a", 64) + `"}`)
				if fault == "wrong "+command.Kind+" acknowledgement" {
					result.Receipt = []byte(`{"sha256":""}`)
				}
			}
			if command.Kind == "stop-services" {
				receipt := maintenanceStoppedServicesFixture(f, result.CompletedAt, command.ValidUntil.Truncate(time.Second))
				if fault == "wrong stopped services" {
					receipt.ProviderBoundarySHA256 = strings.Repeat("f", 64)
				}
				result.Receipt, _ = json.Marshal(receipt)
			}
			if command.Kind == "stop-engine" {
				receipt := maintenanceStoppedEngineFixture(f, result.CompletedAt)
				if fault == "wrong stopped engine" {
					receipt.Units[1].StoppedVerified = false
				}
				result.Receipt, _ = json.Marshal(receipt)
			}
			if command.Kind == "refresh" {
				var nextEnvelope hostoperation.MaintenanceEnvelope
				if !canonicalGrowthRecord(command.Payload, &nextEnvelope) {
					done <- errors.New("bad refresh")
					return
				}
				var nextRequest hostoperation.MaintenanceRequest
				if !canonicalGrowthRecord(nextEnvelope.Request, &nextRequest) {
					done <- errors.New("bad refresh request")
					return
				}
				receipt := hostoperation.MaintenanceRefreshRecord{Schema: "HostMaintenanceRefreshV1", OperationID: f.h.review.OperationID, ApprovalSHA256: request.ApprovalSHA256, AcquisitionSHA256: request.AcquisitionSHA256, PreviousRequestSHA256: backupHash(envelope.Request), RequestSHA256: backupHash(nextEnvelope.Request), PreviousLockSHA256: backupHash(request.Lock), LockSHA256: backupHash(nextRequest.Lock), PreviousGeneration: request.LockGeneration, LockGeneration: nextRequest.LockGeneration, RecordedAt: result.CompletedAt}
				receiptRaw, _ := json.Marshal(receipt)
				result.Receipt, _ = json.Marshal(receiptRaw)
				result.RequestSHA256 = backupHash(nextEnvelope.Request)
				envelope, request = nextEnvelope, nextRequest
			}
			body, _ := json.Marshal(result)
			if err := hostoperation.WriteMaintenanceMessage(channel, body, 32768); err != nil {
				done <- nil
				return
			}
			previous = backupHash(body)
		}
	}()
	return client
}

func TestMaintenanceControllerPersistsBeforeCommandsAndFencesFailure(t *testing.T) {
	base := newMaintenanceSessionFixture(t)
	_ = base.manager.Stop(context.Background())
	for index, fault := range []string{"none", "signing error", "wrong signature", "expired during signing", "refresh", "wrong begin binding", "wrong pause binding", "wrong drain binding", "wrong bridge binding", "nil validator", "stage skip", "reject receipt", "lost reply", "changed journal", "extra journal", "expired admission", "callback without finish", "owner stopped", "caller canceled", "changed history"} {
		t.Run(fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", index+100))
			var received atomic.Int32
			connected := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads := maintenanceControllerReads{
				admission: func(context.Context) ([]byte, error) {
					return json.Marshal(struct {
						Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
						ValidUntil                                                  time.Time
					}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(time.Minute)})
				},
				during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					connected++
					return duringOriginalVMMaintenanceSession(ctx, f.h, f.access, public, signed, f.clock, f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, fault, &received), nil }), work)
				},
			}
			var leaked *maintenanceControllerSession
			var refreshes int32
			work := func(s *maintenanceControllerSession) error {
				leaked = s
				switch fault {
				case "changed history":
					for name := range s.history.basis.source.files {
						if err := os.WriteFile(filepath.Join(s.history.basis.source.directory.Path(), name), []byte(`{}`), 0600); err != nil {
							return err
						}
						break
					}
				case "changed journal":
					if err := os.WriteFile(s.journal.path("intent"), []byte(`{}`), 0600); err != nil {
						t.Error(err)
						return err
					}
				case "extra journal":
					if err := os.WriteFile(s.journal.path("unexpected"), []byte(`{}`), 0600); err != nil {
						t.Error(err)
						return err
					}
				case "expired admission":
					s.admissionUntil = f.clock().Add(-time.Second)
				case "callback without finish":
					return nil
				case "owner stopped":
					_ = f.manager.Stop(context.Background())
					select {
					case <-s.ctx.Done():
					case <-time.After(12 * time.Second):
						t.Error("owner monitor did not cancel")
						return errors.New("owner monitor did not cancel")
					}
				case "caller canceled":
					cancel()
					select {
					case <-s.ctx.Done():
					case <-time.After(time.Second):
						t.Error("caller did not cancel")
						return errors.New("caller did not cancel")
					}
				}
				for _, kind := range []string{"begin", "pause-pitr", "drain-pitr", "bridge-pitr", "pitr-bytes", "route-bytes", "provider-boundary", "stop-services", "stop-engine", "finish"} {
					var payload []byte
					if kind == "pitr-bytes" || kind == "route-bytes" || kind == "provider-boundary" {
						payload = []byte(`{}`)
					}
					validator := func(_ context.Context, r hostoperation.MaintenanceCommandResult) error {
						path := s.journal.path(fmt.Sprintf("command-%06d-receipt", r.Sequence))
						raw, err := os.ReadFile(path)
						if err != nil || !json.Valid(raw) {
							t.Error("receipt not durable before validation")
							return errors.New("missing receipt")
						}
						if fault == "reject receipt" {
							return errors.New("receipt refused")
						}
						return nil
					}
					if kind == "finish" || fault == "nil validator" {
						validator = nil
					}
					if fault == "stage skip" {
						kind = "pause-pitr"
					}
					renew := func() error {
						signed, err := f.owner.SignedVMMaintenanceHostRequest(s.ctx, f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
						if err != nil {
							return err
						}
						before := s.requestUntil
						refreshValidator := func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
							clear(signed) // Caller-owned bytes cannot rewrite the command snapshot.
							return validator(ctx, result)
						}
						if refreshes == 0 {
							if err := s.refresh(signed, before); err != nil {
								return err
							}
						} else if _, err := s.exchange("refresh", signed, before, refreshValidator); err != nil {
							return err
						}
						if !s.requestUntil.After(before) {
							return errors.New("refresh did not extend controller deadline")
						}
						refreshes++
						return nil
					}
					// Keep the real two-minute request window during slower race-instrumented
					// history checks; never manufacture a longer signed expiry for the fixture.
					if fault == "refresh" && kind != "begin" && kind != "finish" && time.Until(s.requestUntil) < 90*time.Second {
						if err := renew(); err != nil {
							return err
						}
					}
					var exchangeErr error
					if kind == "begin" && (fault == "none" || fault == "refresh" || fault == "wrong begin binding") {
						exchangeErr = s.begin(s.requestUntil)
					} else if kind == "pause-pitr" && (fault == "none" || fault == "refresh" || fault == "wrong pause binding" || fault == "wrong drain binding" || fault == "wrong bridge binding") {
						_, exchangeErr = s.pausePITR(s.requestUntil)
						if exchangeErr == nil && s.paused == nil {
							t.Fatal("pause acknowledgement not retained")
						}
					} else if kind == "drain-pitr" && (fault == "none" || fault == "refresh" || fault == "wrong drain binding" || fault == "wrong bridge binding") {
						_, exchangeErr = s.drainPITR(s.requestUntil)
						if exchangeErr == nil && s.drained == nil {
							t.Fatal("drained index not retained")
						}
					} else if kind == "bridge-pitr" && (fault == "none" || fault == "refresh" || fault == "wrong bridge binding") {
						_, exchangeErr = s.bridgePITR(s.requestUntil)
						if exchangeErr == nil && s.bridged == nil {
							t.Fatal("bridge input not retained")
						}
					} else {
						_, exchangeErr = s.exchange(kind, payload, s.requestUntil, validator)
					}
					if err := exchangeErr; err != nil {
						t.Logf("exchange %s refused with request remaining %s and context %v", kind, time.Until(s.requestUntil), s.ctx.Err())
						return err
					}
					if fault == "refresh" && kind == "begin" {
						// Exercise both the concrete validator and the mutable-caller
						// regression. Each request must use genuinely renewed evidence.
						for range 2 {
							timer := time.NewTimer(control.OwnershipEvidenceReuse + time.Second)
							select {
							case <-s.ctx.Done():
								timer.Stop()
								return s.ctx.Err()
							case <-timer.C:
							}
							if err := renew(); err != nil {
								return err
							}
						}
					}
				}
				return nil
			}
			signer := maintenanceOpaqueSigner{public: f.key.Public().(ed25519.PublicKey), sign: func(message []byte) ([]byte, error) {
				if leaked != nil {
					switch fault {
					case "signing error":
						return nil, errors.New("private signing backend details")
					case "wrong signature":
						return make([]byte, ed25519.SignatureSize), nil
					case "expired during signing":
						leaked.until = f.clock().Add(-time.Second)
					}
				}
				return ed25519.Sign(f.key, message), nil
			}}
			result, err := duringOwnedOriginalVMMaintenanceSession(ctx, f.h, f.approval, f.owner, signer, issuedMaintenanceHostCredential(f.access), f.clock, reads, work)
			if fault == "none" || fault == "refresh" {
				expected := int32(10)
				if fault == "refresh" {
					expected += refreshes
					if refreshes < 2 {
						t.Fatal("refresh case never renewed")
					}
				}
				if err != nil || !json.Valid(result) || received.Load() != expected {
					t.Fatal("complete journal session refused", err, received.Load())
				}
				var completion struct {
					ApprovalSHA256, ReviewSHA256, FinalOutcomeSHA256, OwnerEvidenceSHA256 string
					Ownership                                                             json.RawMessage
				}
				if json.Unmarshal(result, &completion) != nil || completion.ApprovalSHA256 != f.approval.Scope().EnvelopeSHA256 || completion.ReviewSHA256 != f.h.digest || completion.OwnerEvidenceSHA256 != backupHash(completion.Ownership) || completion.FinalOutcomeSHA256 != backupHash(leaked.journal.records[fmt.Sprintf("command-%06d-outcome", expected)].data) {
					t.Fatal("completion lost final command or ownership binding")
				}
			} else if err == nil || result != nil {
				t.Fatal("failed session accepted")
			}
			switch fault {
			case "signing error", "wrong signature", "expired during signing", "nil validator", "stage skip", "changed history", "changed journal", "extra journal", "expired admission", "callback without finish", "owner stopped", "caller canceled":
				if received.Load() != 0 {
					t.Fatal("command after refusal")
				}
			}
			if fault == "wrong pause binding" {
				if received.Load() != 2 || leaked.paused != nil {
					t.Fatal("rejected pause advanced or dispatched another command")
				}
				var outcome struct{ Succeeded bool }
				raw, err := os.ReadFile(leaked.journal.path("command-000002-outcome"))
				if err != nil || json.Unmarshal(raw, &outcome) != nil || outcome.Succeeded {
					t.Fatal("rejected pause outcome missing")
				}
				if _, err := os.Stat(leaked.journal.path("command-000002-receipt")); err != nil {
					t.Fatal("rejected pause receipt missing")
				}
			}
			if fault == "wrong drain binding" {
				if received.Load() != 3 || leaked.drained != nil {
					t.Fatal("rejected drain advanced or dispatched another command")
				}
				var outcome struct{ Succeeded bool }
				raw, err := os.ReadFile(leaked.journal.path("command-000003-outcome"))
				if err != nil || json.Unmarshal(raw, &outcome) != nil || outcome.Succeeded {
					t.Fatal("rejected drain outcome missing")
				}
				if _, err := os.Stat(leaked.journal.path("command-000003-receipt")); err != nil {
					t.Fatal("rejected drain receipt missing")
				}
			}
			if fault == "wrong bridge binding" {
				if received.Load() != 4 || leaked.bridged != nil {
					t.Fatal("rejected bridge advanced or dispatched another command")
				}
				var outcome struct{ Succeeded bool }
				raw, err := os.ReadFile(leaked.journal.path("command-000004-outcome"))
				if err != nil || json.Unmarshal(raw, &outcome) != nil || outcome.Succeeded {
					t.Fatal("rejected bridge outcome missing")
				}
				if _, err := os.Stat(leaked.journal.path("command-000004-receipt")); err != nil {
					t.Fatal("rejected bridge receipt missing")
				}
			}
			if fault == "reject receipt" || fault == "wrong begin binding" || fault == "lost reply" {
				if received.Load() != 1 {
					t.Fatal("uncertain command retried")
				}
			}
			if fault == "reject receipt" || fault == "wrong begin binding" || fault == "lost reply" {
				var outcome struct{ Succeeded bool }
				raw, err := os.ReadFile(leaked.journal.path("command-000001-outcome"))
				if err != nil || json.Unmarshal(raw, &outcome) != nil || outcome.Succeeded {
					t.Fatal("failed exchange not durably recorded")
				}
				_, receiptErr := os.Stat(leaked.journal.path("command-000001-receipt"))
				if (fault == "reject receipt" || fault == "wrong begin binding") && receiptErr != nil || fault == "lost reply" && !os.IsNotExist(receiptErr) {
					t.Fatal("receipt presence misstates returned evidence")
				}
			}
			if leaked == nil {
				t.Fatal("fixture never entered session")
			}
			if _, err := leaked.exchange("begin", nil, f.clock().Add(time.Second), func(context.Context, hostoperation.MaintenanceCommandResult) error { return nil }); err == nil {
				t.Fatal("escaped controller retained authority")
			}
			prior := connected
			if _, err := duringOwnedOriginalVMMaintenanceSession(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads, work); err == nil || connected != prior {
				t.Fatal("existing journal reopened a host session")
			}
		})
	}
}

func TestMaintenanceSessionRejectsIdentityDriftBeforeController(t *testing.T) {
	f := newMaintenanceSessionFixture(t)
	signed, err := f.owner.SignedVMMaintenanceHostRequest(context.Background(), f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"signature", "foreign project", "profile", "pin", "post-open project", "canceled", "long access"} {
		t.Run(fault, func(t *testing.T) {
			var received atomic.Int32
			connects, identityCalls, callbacks := 0, 0, 0
			reads := f.reads(func(context.Context) (net.Conn, error) {
				connects++
				return maintenanceSessionSSH(t, f, "", &received), nil
			})
			originalIdentity := reads.identity
			reads.identity = func(ctx context.Context) (string, error) {
				identityCalls++
				if fault == "foreign project" || fault == "post-open project" && identityCalls == 2 {
					return "999", nil
				}
				return originalIdentity(ctx)
			}
			if fault == "profile" {
				reads.profile = func(context.Context) (OSLoginIdentity, error) { return OSLoginIdentity{}, nil }
			}
			if fault == "pin" {
				reads.pin = func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					return BootstrapHostKeyObservation{}, nil
				}
			}
			wire := append([]byte(nil), signed...)
			if fault == "signature" {
				wire[len(wire)-3] ^= 1
			}
			access := f.access
			if fault == "long access" {
				access.ExpiresAt = f.clock().Add(vmmaintenance.MaxRestartDuration + time.Minute).Truncate(time.Second)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			err := duringOriginalVMMaintenanceSession(ctx, f.h, access, f.key.Public().(ed25519.PublicKey), wire, f.clock, reads, func(context.Context, *hosttransport.MaintenanceSession) error { callbacks++; return nil })
			if err == nil || callbacks != 0 || received.Load() != 0 {
				t.Fatal("invalid admission reached controller")
			}
			if fault != "post-open project" && connects != 0 {
				t.Fatal("invalid identity reached SSH")
			}
		})
	}
}

func TestMaintenanceSessionClientRefusesMissingProviderBoundary(t *testing.T) {
	for _, client := range []*ReadClient{nil, {clock: func() time.Time { return time.Now().UTC() }}} {
		called := false
		receipt, err := client.duringOwnedOriginalVMMaintenanceSession(context.Background(), OriginalVMMaintenanceOwnedInspectionOptions{}, nil, func(*maintenanceControllerSession) error { called = true; return nil })
		if err == nil || receipt != nil || called {
			t.Fatal("missing provider boundary reached maintenance callback")
		}
	}
}
