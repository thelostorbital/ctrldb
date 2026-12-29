// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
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

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

func maintenanceResumePowerIO(f maintenanceSessionFixture) maintenancePowerIO {
	return maintenancePowerIO{
		boundary: func(context.Context) (vmmaintenance.ProviderBoundary, error) {
			return maintenanceFreshPowerBoundary(f), nil
		},
		prepare: func(context.Context) error { return nil },
		before: func(_ context.Context, target sdkInstancePowerIDTarget, expected instancePowerExpectation, _ string, until time.Time) (instancePowerPrecondition, error) {
			state := "RUNNING"
			if target.Action == "start" {
				state = "TERMINATED"
			}
			return instancePowerPrecondition{instancePowerState: instancePowerState{expected: expected, state: state, observedAt: f.clock(), validUntil: until}, target: target}, nil
		},
		dispatch: func(_ context.Context, target sdkInstancePowerIDTarget) ([]byte, error) {
			now := f.clock()
			base := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
			return json.Marshal(map[string]any{"id": "3001", "name": "operation-example", "kind": "compute#operation",
				"selfLink": base + "/operations/operation-example", "targetId": target.InstanceID, "targetLink": base + "/instances/" + recordedPowerTarget(target.Action, target.InstanceID, "ctrldb-example-vm"),
				"zone": base, "clientOperationId": target.RequestID, "user": target.Account, "operationType": target.Action,
				"status": "DONE", "progress": 100, "insertTime": now, "startTime": now, "endTime": now})
		},
		after: func(_ context.Context, submission instancePowerSubmission, expected instancePowerExpectation, _ string, until time.Time) (instancePowerReadback, error) {
			state := "TERMINATED"
			if submission.target.Action == "start" {
				state = "RUNNING"
			}
			return instancePowerReadback{instancePowerState: instancePowerState{expected: expected, state: state, observedAt: f.clock(), validUntil: until},
				action: submission.target.Action, operation: submission.response}, nil
		},
	}
}

// A real SSH peer checks durable intent before returning receipt data. It does
// not simulate Linux native authority or successful database recovery.
func maintenanceRecoveryBeginSSH(t *testing.T, f maintenanceSessionFixture, fault string, received *atomic.Int32,
	respond ...func(hostoperation.MaintenanceCommand) (any, error)) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	_ = listener.Close()
	if err != nil {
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
		case <-time.After(3 * time.Second):
			t.Error("recovery SSH peer stalled")
		}
	})
	go func() {
		defer func() { _ = server.Close() }()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(f.host)
		conn, channels, requests, err := ssh.NewServerConn(server, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			done <- nil
			return
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = ch.Close() }()
		req, ok := <-reqs
		var cmd struct{ Command string }
		if !ok || req.Type != "exec" || ssh.Unmarshal(req.Payload, &cmd) != nil || !strings.Contains(cmd.Command, " run-maintenance-resume-session --stack ") {
			done <- errors.New("wrong recovery exec")
			return
		}
		_ = req.Reply(true, nil)
		raw, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceEnvelopeBytes)
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if err != nil || !canonicalGrowthRecord(raw, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
			done <- errors.New("bad admission")
			return
		}
		challenge := hostoperation.MaintenanceChallenge{Schema: "HostMaintenanceResumeChallengeV1", OperationID: f.h.review.OperationID,
			RequestSHA256: backupHash(envelope.Request), Nonce: strings.Repeat("9", 64), IssuedAt: f.clock(), ValidUntil: request.ValidUntil}
		challengeRaw, _ := json.Marshal(challenge)
		if hostoperation.WriteMaintenanceMessage(ch, challengeRaw, 4096) != nil {
			done <- nil
			return
		}
		previous, requestHash := backupHash(challengeRaw), challenge.RequestSHA256
		for sequence := uint64(1); ; sequence++ {
			raw, err = hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceCommandBytes)
			if err != nil {
				done <- nil
				return
			}
			command, digest, err := hostoperation.VerifyMaintenanceResumeCommand(raw, f.key.Public().(ed25519.PublicKey), f.clock())
			if err != nil || command.Sequence != sequence || command.PreviousSHA256 != previous ||
				command.RequestSHA256 != requestHash || command.ChallengeNonce != challenge.Nonce ||
				(sequence == 1 && command.Kind != "resume-begin") {
				done <- errors.New("bad recovery command binding")
				return
			}
			prefix := "deployment-vm-maintenance-" + f.approval.Scope().OperationID + "-host-resume"
			intentRaw, err := os.ReadFile(filepath.Join(f.h.basis.source.directory.Path(), fmt.Sprintf("%s.command-%06d-intent.json", prefix, sequence)))
			var intent struct{ SignedCommand []byte }
			if err != nil || json.Unmarshal(intentRaw, &intent) != nil || string(intent.SignedCommand) != string(raw) {
				done <- errors.New("effect before intent")
				return
			}
			received.Add(1)
			if fault == "lost reply" || fault == "lost "+command.Kind+" reply" {
				done <- nil
				return
			}
			begun := hostoperation.MaintenanceResumeBegun{Schema: "HostMaintenanceResumeBegunV1", OperationID: f.h.review.OperationID,
				BootID: "11111111-1111-1111-1111-111111111111", StoppedBootID: "22222222-2222-2222-2222-222222222222",
				AuthorizationSHA256: f.h.basis.boot.grant.SHA256(), RequestSHA256: requestHash,
				StopSealSHA256: strings.Repeat("a", 64), IntentSHA256: strings.Repeat("b", 64)}
			if fault == "same boot" {
				begun.BootID = begun.StoppedBootID
			}
			var value any = begun
			if len(respond) != 0 {
				value, err = respond[0](command)
				if err != nil {
					done <- err
					return
				}
			} else if command.Kind != "resume-begin" {
				done <- errors.New("unexpected command after begin")
				return
			}
			if command.Kind == "finish" {
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				done <- nil
				return
			}
			if command.Kind == "refresh" {
				var refreshed hostoperation.MaintenanceEnvelope
				if !canonicalGrowthRecord(command.Payload, &refreshed) {
					done <- errors.New("bad refresh payload")
					return
				}
				requestHash = backupHash(refreshed.Request)
			}
			receipt, err := json.Marshal(value)
			if err != nil {
				done <- err
				return
			}
			result := hostoperation.MaintenanceCommandResult{Schema: "HostMaintenanceResumeCommandResultV1", OperationID: command.OperationID,
				RequestSHA256: requestHash, ChallengeNonce: command.ChallengeNonce, Sequence: command.Sequence, CommandSHA256: digest,
				Kind: command.Kind, Receipt: receipt, CompletedAt: f.clock()}
			resultRaw, _ := json.Marshal(result)
			if hostoperation.WriteMaintenanceMessage(ch, resultRaw, 32768) != nil {
				done <- nil
				return
			}
			previous = backupHash(resultRaw)
		}
	}()
	return client
}

func TestMaintenanceRecoveryControllerRecordsBeforeEffectAndConsumesFailure(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	for index, fault := range []string{"partial recovery", "signing error", "wrong signature", "expired during signing", "same boot", "lost reply", "missing restart", "journal tampered", "skipped callback", "swallowed failure"} {
		t.Run(fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", 1200+index))
			var received atomic.Int32
			var escaped *maintenanceResumeController
			connects := 0
			_, err := duringStoppedPowerFixture(t, context.Background(), f, true, func(parent *maintenanceControllerSession) error {
				io := maintenanceResumePowerIO(f)
				if err := parent.changePower("stop", "11111111-1111-4111-8111-111111111111", parent.providerBoundary.ValidUntil, io); err != nil {
					return err
				}
				if fault != "missing restart" {
					if err := parent.changePower("start", "22222222-2222-4222-8222-222222222222", parent.providerBoundary.ValidUntil, io); err != nil {
						return err
					}
				}
				if fault == "journal tampered" {
					if err := os.WriteFile(parent.journal.path("unexpected"), []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				parent.key = maintenanceOpaqueSigner{public: f.key.Public().(ed25519.PublicKey), sign: func(message []byte) ([]byte, error) {
					if escaped != nil {
						switch fault {
						case "signing error":
							return nil, errors.New("private signing backend details")
						case "wrong signature":
							return make([]byte, ed25519.SignatureSize), nil
						case "expired during signing":
							escaped.until = f.clock().Add(-time.Second)
						}
					}
					return ed25519.Sign(f.key, message), nil
				}}
				return parent.duringRecovery(f.owner, f.access, func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					if fault == "skipped callback" {
						return nil
					}
					err := duringOriginalVMMaintenanceResumeSession(ctx, f.h, f.access, public, signed, f.clock,
						f.reads(func(context.Context) (net.Conn, error) {
							connects++
							return maintenanceRecoveryBeginSSH(t, f, fault, &received), nil
						}), work)
					if fault == "swallowed failure" {
						return nil
					}
					return err
				}, func(child *maintenanceResumeController) error {
					escaped = child
					err := child.begin(child.requestUntil)
					if (fault == "partial recovery" || fault == "swallowed failure") && (err != nil || child.begun == nil) {
						t.Fatal("valid durable begin refused", err)
					}
					if fault != "partial recovery" && fault != "swallowed failure" && err == nil {
						t.Fatal("invalid begin accepted")
					}
					// Beginning recovery is deliberately not terminal completion.
					return err
				})
			})
			if err == nil {
				t.Fatal("partial or failed recovery reported complete")
			}
			if fault == "missing restart" || fault == "journal tampered" || fault == "skipped callback" {
				if connects != 0 || received.Load() != 0 || escaped != nil {
					t.Fatal("invalid predecessor reached recovery")
				}
				return
			}
			if fault == "signing error" || fault == "wrong signature" || fault == "expired during signing" {
				if connects != 1 || received.Load() != 0 || escaped == nil || !escaped.failed {
					t.Fatal("signing failure dispatched or retained authority")
				}
				if err := escaped.begin(f.clock().Add(time.Second)); err == nil || received.Load() != 0 {
					t.Fatal("signing failure retried")
				}
				return
			}
			if connects != 1 || received.Load() != 1 || escaped == nil {
				t.Fatalf("recovery effect count: connects=%d received=%d entered=%t error=%v", connects, received.Load(), escaped != nil, err)
			}
			if err := escaped.begin(f.clock().Add(time.Second)); err == nil || received.Load() != 1 {
				t.Fatal("escaped failed controller retried")
			}
			outcome := escaped.journal.records["command-000001-outcome"].data
			var r struct{ Succeeded bool }
			if json.Unmarshal(outcome, &r) != nil || r.Succeeded != (fault == "partial recovery" || fault == "swallowed failure") {
				t.Fatal("outcome misstates effect acknowledgement")
			}
			_, receiptExists := escaped.journal.records["command-000001-receipt"]
			if receiptExists == (fault == "lost reply") {
				t.Fatal("forensic receipt presence")
			}
		})
	}
}
