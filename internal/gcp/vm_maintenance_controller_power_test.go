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

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// Exercise the actual owner, signed host protocol and durable command journal.
// Only cloud IO is substituted; component tests separately exercise the concrete
// numeric provider precondition, transport, operation and readback adapters.
func duringStoppedPowerFixture(t *testing.T, ctx context.Context, f maintenanceSessionFixture, finish bool, work func(*maintenanceControllerSession) error) ([]byte, error) {
	t.Helper()
	var received atomic.Int32
	reads := maintenanceControllerReads{
		admission: func(context.Context) ([]byte, error) {
			return json.Marshal(struct {
				Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
				ValidUntil                                                  time.Time
			}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(time.Minute)})
		},
		during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			return duringOriginalVMMaintenanceSession(ctx, f.h, f.access, public, signed, f.clock,
				f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, "none", &received), nil }), work)
		},
	}
	return duringOwnedOriginalVMMaintenanceSession(ctx, f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads, func(s *maintenanceControllerSession) error {
		if err := prepareStoppedPowerFixture(f, s, finish); err != nil {
			return err
		}
		return work(s)
	})
}

func prepareStoppedPowerFixture(f maintenanceSessionFixture, s *maintenanceControllerSession, finish bool) error {
	if err := s.begin(s.requestUntil); err != nil {
		return err
	}
	if _, err := s.pausePITR(s.requestUntil); err != nil {
		return err
	}
	if _, err := s.drainPITR(s.requestUntil); err != nil {
		return err
	}
	if _, err := s.bridgePITR(s.requestUntil); err != nil {
		return err
	}
	pitr := maintenanceRecoveryPITRFixture(s)
	if s.history.review.ValidUntil.Before(pitr.ValidUntil) {
		pitr.ValidUntil = s.history.review.ValidUntil
	}
	if err := s.recordPITRBytes(pitr, s.requestUntil); err != nil {
		return err
	}
	raw, _ := json.Marshal(pitr)
	now, hash := f.clock(), strings.Repeat("c", 64)
	route := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: s.history.digest, InputSHA256: s.bridged.SHA256(), ByteReceiptSHA256: backupHash(raw), HomeRouteSHA256: hash, SelectedPairsSHA256: hash, VerifiedPairsSHA256: hash, Objects: s.bridged.Window.Chunks + 3, DownloadedBytes: 1000, ObservedAt: now, CompletedAt: now, ValidUntil: pitr.ValidUntil}
	if err := s.recordRouteBytes(route, s.requestUntil); err != nil {
		return err
	}
	now = f.clock()
	boundary := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: s.history.digest, ApprovalSHA256: s.approval.Scope().EnvelopeSHA256, RecoverySHA256: s.history.review.RecoverySHA256, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash, ComputeSHA256: hash, CostComparisonSHA256: hash, ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
	if s.history.review.ValidUntil.Before(boundary.ValidUntil) {
		boundary.ValidUntil = s.history.review.ValidUntil
	}
	if err := s.recordProviderBoundary(boundary, s.requestUntil); err != nil {
		return err
	}
	if err := s.stopServices(s.requestUntil); err != nil {
		return err
	}
	// The engine stop's own provider check (verifyProviderForEngineStop).
	s.mu.Lock()
	engine := boundary
	engine.ObservedAt, engine.CompletedAt = f.clock(), f.clock()
	s.engineBoundary = &engine
	s.mu.Unlock()
	if err := s.stopEngine(s.requestUntil); err != nil {
		return err
	}
	if finish {
		if err := s.finishStoppedHost(s.requestUntil); err != nil {
			return err
		}
	}
	return nil
}

// maintenanceFreshPowerBoundary is a fresh provider check for one power change.
func maintenanceFreshPowerBoundary(f maintenanceSessionFixture) vmmaintenance.ProviderBoundary {
	now, hash := f.clock(), strings.Repeat("c", 64)
	boundary := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: f.h.digest, ApprovalSHA256: f.approval.Scope().EnvelopeSHA256, RecoverySHA256: f.h.review.RecoverySHA256, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash, ComputeSHA256: hash, CostComparisonSHA256: hash, ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
	if f.h.review.ValidUntil.Before(boundary.ValidUntil) {
		boundary.ValidUntil = f.h.review.ValidUntil
	}
	return boundary
}

func TestMaintenancePowerDispatchIsOwnedJournaledAndSingleUse(t *testing.T) {
	base := newMaintenanceSessionFixture(t)
	_ = base.manager.Stop(context.Background())
	for index, tt := range []struct {
		fault   string
		calls   int
		success bool
	}{
		{"stop", 1, true}, {"restart", 2, true},
		{"host not finished", 0, false}, {"start first", 0, false},
		{"bad request", 0, false}, {"prepare denied", 0, false},
		{"boundary denied", 0, false}, {"stale boundary", 0, false},
		{"before denied", 0, false}, {"expired precondition", 0, false},
		{"journal tampered", 0, false}, {"canceled before", 0, false},
		{"ambiguous dispatch", 1, false}, {"bad operation", 1, false},
		{"canceled after dispatch", 1, false}, {"readback denied", 1, false},
		{"canceled after readback", 1, false}, {"repeat stop", 1, false},
		{"start on stop plan", 1, false}, {"reused request", 1, false},
	} {
		t.Run(tt.fault, func(t *testing.T) {
			source := base
			history := *base.h
			source.h = &history
			if tt.fault != "stop" && tt.fault != "start on stop plan" {
				source.h.review.Action = "restart"
			}
			f := source.forOperation(t, fmt.Sprintf("op-%016x", index+800))
			// Long enough for the fixture's commands, which run to the signed
			// request's two-minute deadline; the stream ends with this context.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			var session *maintenanceControllerSession
			calls, afterCalls := 0, 0
			boundaries := 0
			io := maintenancePowerIO{
				boundary: func(ctx context.Context) (vmmaintenance.ProviderBoundary, error) {
					boundaries++
					if ctx.Err() != nil {
						t.Fatal("provider check after cancellation")
					}
					if tt.fault == "boundary denied" {
						return vmmaintenance.ProviderBoundary{}, errors.New("SYNTHETIC_SECRET")
					}
					fresh := maintenanceFreshPowerBoundary(f)
					if tt.fault == "stale boundary" {
						fresh.ValidUntil = fresh.CompletedAt
					}
					return fresh, nil
				},
				prepare: func(context.Context) error {
					if tt.fault == "prepare denied" {
						return errors.New("SYNTHETIC_SECRET")
					}
					return nil
				},
				before: func(ctx context.Context, target sdkInstancePowerIDTarget, expected instancePowerExpectation, number string, until time.Time) (instancePowerPrecondition, error) {
					if ctx.Err() != nil || target.InstanceID != f.h.review.Instance.ID || expected.host != f.h.basis.source.host || number != f.h.review.ProjectNumber {
						t.Fatal("unbound pre-dispatch observation")
					}
					if tt.fault == "before denied" {
						return instancePowerPrecondition{}, errors.New("SYNTHETIC_SECRET")
					}
					state := "RUNNING"
					if target.Action == "start" {
						state = "TERMINATED"
					}
					now := f.clock()
					proof := instancePowerPrecondition{instancePowerState: instancePowerState{expected: expected, state: state, observedAt: now, validUntil: until}, target: target}
					switch tt.fault {
					case "expired precondition":
						proof.validUntil = now
					case "journal tampered":
						path := filepath.Join(session.journal.directory.Path(), session.journal.prefix+".unexpected.json")
						if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
							t.Fatal(err)
						}
					case "canceled before":
						cancel()
					}
					return proof, nil
				},
				dispatch: func(ctx context.Context, target sdkInstancePowerIDTarget) ([]byte, error) {
					calls++
					if ctx.Err() != nil || !maintenanceJournalUnchanged(session.journal) || len(session.journal.records["provider-"+target.Action+"-intent"].data) == 0 {
						t.Fatal("dispatch without current durable intent")
					}
					now := f.clock()
					base := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
					id := target.InstanceID
					if tt.fault == "bad operation" {
						id = "9999"
					}
					raw, err := json.Marshal(map[string]any{
						"id": "3001", "name": "operation-example", "kind": "compute#operation",
						"selfLink": base + "/operations/operation-example", "targetId": id, "targetLink": base + "/instances/" + recordedPowerTarget(target.Action, target.InstanceID, "ctrldb-example-vm"),
						"zone": base, "clientOperationId": target.RequestID, "user": target.Account,
						"operationType": target.Action, "status": "DONE", "progress": 100,
						"insertTime": now, "startTime": now, "endTime": now,
					})
					if err != nil {
						t.Fatal(err)
					}
					if tt.fault == "canceled after dispatch" {
						cancel()
					}
					if tt.fault == "ambiguous dispatch" {
						return raw, errors.New("SYNTHETIC_SECRET")
					}
					return raw, nil
				},
				after: func(ctx context.Context, submission instancePowerSubmission, expected instancePowerExpectation, number string, until time.Time) (instancePowerReadback, error) {
					afterCalls++
					if ctx.Err() != nil || len(session.journal.records["provider-"+submission.target.Action+"-response"].data) == 0 || number != f.h.review.ProjectNumber {
						t.Fatal("readback before response preservation")
					}
					proof := instancePowerReadback{instancePowerState: instancePowerState{expected: expected, state: "TERMINATED", observedAt: f.clock(), validUntil: until},
						action: submission.target.Action, operation: submission.response}
					if submission.target.Action == "start" {
						proof.state = "RUNNING"
					}
					if tt.fault == "readback denied" {
						return instancePowerReadback{}, errors.New("SYNTHETIC_SECRET")
					}
					if tt.fault == "canceled after readback" {
						cancel()
					}
					return proof, nil
				},
			}
			raw, err := duringStoppedPowerFixture(t, ctx, f, tt.fault != "host not finished", func(s *maintenanceControllerSession) error {
				session = s
				action, request := "stop", "11111111-1111-4111-8111-111111111111"
				if tt.fault == "start first" {
					action = "start"
				}
				if tt.fault == "bad request" {
					request = ""
				}
				until := s.providerBoundary.ValidUntil
				if err := s.changePower(action, request, until, io); err != nil {
					return err
				}
				switch tt.fault {
				case "restart", "start on stop plan":
					return s.changePower("start", "22222222-2222-4222-8222-222222222222", until, io)
				case "repeat stop":
					return s.changePower("stop", request, until, io)
				case "reused request":
					return s.changePower("start", request, until, io)
				}
				return nil
			})
			if (err == nil) != tt.success || (len(raw) != 0) != tt.success || calls != tt.calls || session == nil {
				t.Fatal("unexpected power outcome", tt.fault, err, calls, tt.calls)
			}
			// Every dispatch had its own fresh provider check, journaled first.
			if calls > boundaries || calls > 0 && len(session.journal.records["provider-stop-boundary"].data) == 0 ||
				calls > 1 && len(session.journal.records["provider-start-boundary"].data) == 0 {
				t.Fatal("power dispatch without its own provider check", tt.fault, calls, boundaries)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider error leaked")
			}
			if tt.fault == "ambiguous dispatch" || tt.fault == "bad operation" || tt.fault == "canceled after dispatch" {
				if afterCalls != 0 || len(session.journal.records["provider-stop-response"].data) == 0 || len(session.journal.records["provider-stop-outcome"].data) == 0 {
					t.Fatal("ambiguous dispatch was followed or evidence was lost")
				}
			}
			if !session.failed || session.changePower("stop", "33333333-3333-4333-8333-333333333333", f.clock().Add(time.Second), io) == nil || calls != tt.calls {
				t.Fatal("escaped session retried a provider mutation")
			}
		})
	}
}
