// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

func TestOriginalRestartRejectsMissingOrWrongAdmissionBeforeEffects(t *testing.T) {
	for _, client := range []*ReadClient{nil, {}, {clock: func() time.Time { return time.Now().UTC() }, boundary: &processBoundary{}}} {
		raw, err := client.RestartOwnedOriginalVM(context.Background(), OriginalVMRestartOptions{})
		if err == nil || len(raw) != 0 {
			t.Fatal("missing restart admission accepted")
		}
	}
	f := newMaintenanceSessionFixture(t, "stop")
	c := &ReadClient{clock: f.clock, boundary: &processBoundary{}}
	owned := OriginalVMMaintenanceOwnedInspectionOptions{
		Admission: OriginalVMMaintenanceAdmissionOptions{Directory: f.h.basis.source.directory, Approval: f.approval},
		Owner:     f.owner, ControllerKey: f.key,
	}
	raw, err := c.RestartOwnedOriginalVM(context.Background(), OriginalVMRestartOptions{owned, f.access, 1 << 20})
	if err == nil || len(raw) != 0 {
		t.Fatal("stop approval accepted as restart")
	}
	entries, err := os.ReadDir(f.h.basis.source.directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	prefix := "deployment-vm-maintenance-" + f.approval.Scope().OperationID + "-host"
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			t.Fatal("wrong approval produced a host effect journal")
		}
	}
}

func TestMaintenanceRestartDeadlinesNeverExtendMissingOrExpiredBounds(t *testing.T) {
	now := time.Now().UTC()
	later, earliest := now.Add(time.Minute), now.Add(time.Second)
	if got := maintenanceEarliestDeadline(now, later, earliest); got != earliest {
		t.Fatal("deadline did not select earliest bound")
	}
	for _, bounds := range [][]time.Time{nil, {time.Time{}}, {now}, {now.Add(-time.Second)}, {later, time.Time{}}, {later.In(time.FixedZone("other", 3600))}} {
		if !maintenanceEarliestDeadline(now, bounds...).IsZero() {
			t.Fatal("invalid bound admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitMaintenanceRecoveryProbe(ctx, func() time.Time { return now }, later) == nil ||
		waitMaintenanceRecoveryProbe(context.Background(), func() time.Time { return now }, earliest) == nil {
		t.Fatal("probe wait ignored cancellation or deadline")
	}
	var preparation *maintenanceControllerSession
	var recovery *maintenanceResumeController
	if !preparation.restartDeadline().IsZero() || !recovery.restartDeadline().IsZero() ||
		preparation.refreshRestartIfNeeded(nil) == nil || recovery.refreshRestartIfNeeded(nil) == nil {
		t.Fatal("missing custody admitted a deadline or refresh")
	}
}

func TestRestartPreparationCoordinatorStopsBeforeSignalsWithoutByteVerifier(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	var received atomic.Int32
	var escaped *maintenanceControllerSession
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
	result, err := duringOwnedOriginalVMMaintenanceSession(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
		func(s *maintenanceControllerSession) error {
			escaped = s
			return s.prepareOriginalRestart(nil, f.owner, OriginalVMMaintenanceAdmissionOptions{}, 1<<20)
		})
	// begin, pause and drain reach the host; without a reader the DR catch-up
	// refuses before the bridge (it runs ahead of the bridge; live attempt 166).
	if err == nil || len(result) != 0 || received.Load() != 3 || escaped == nil || !escaped.failed ||
		escaped.servicesStopped != nil || escaped.engineStopped != nil || escaped.powerStopped != nil {
		t.Fatal("preparation coordinator crossed byte-verification boundary", err, received.Load())
	}
	if escaped.prepareOriginalRestart(nil, f.owner, OriginalVMMaintenanceAdmissionOptions{}, 1<<20) == nil || received.Load() != 3 {
		t.Fatal("failed preparation coordinator retried")
	}
}

// The admission authorizes sending begin; the host's answer is bounded by the
// signed request, because the host re-checks ownership and quiescence before
// writing the fence (owner decision 2026-12-16; live attempt 157 left the host
// 6 s of a one-minute admission).
func TestRestartBeginIsSentWithinAdmissionAndAnsweredWithinRequest(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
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
				f.reads(func(context.Context) (net.Conn, error) {
					return maintenanceSessionSSH(t, f, "slow begin", &received), nil
				}), work)
		},
	}
	_, err := duringOwnedOriginalVMMaintenanceSession(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
		func(s *maintenanceControllerSession) error {
			s.admissionUntil = f.clock().Add(-time.Nanosecond)
			if !s.restartDeadline().IsZero() {
				t.Fatal("expired initial admission admitted fence")
			}
			// One second of admission left; the host needs 1.5 s to answer.
			s.admissionUntil = f.clock().Add(time.Second)
			got := s.restartDeadline()
			if got.IsZero() || s.fenceAcknowledged || !got.After(s.admissionUntil) || got.After(s.requestUntil) || got.After(s.until) || got.After(s.preparationUntil) {
				t.Fatal("begin deadline not bounded by the request and session alone", got, s.admissionUntil, s.requestUntil)
			}
			if err := s.begin(got); err != nil || !s.fenceAcknowledged {
				t.Fatal("host answer after the admission sent in time was refused", err)
			}
			if !f.clock().After(s.admissionUntil) {
				t.Fatal("fixture host answered inside the admission")
			}
			deadline := s.restartDeadline()
			if deadline.IsZero() || deadline.After(s.requestUntil) || deadline.After(s.until) {
				t.Fatal("acknowledged fence lost bounded preparation window")
			}
			s.requestUntil = f.clock()
			if !s.restartDeadline().IsZero() {
				t.Fatal("acknowledged fence bypassed signed request expiry")
			}
			return errVMMaintenanceSession
		})
	if err == nil || received.Load() != 1 {
		t.Fatal("deadline test issued an unexpected effect", err, received.Load())
	}
}

func TestRestartRecoveryCoordinatorStopsBeforePITRWithoutByteVerifier(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	var received atomic.Int32
	var escaped *maintenanceResumeController
	_, err := duringStoppedPowerFixture(t, context.Background(), f, true, func(parent *maintenanceControllerSession) error {
		power := maintenanceResumePowerIO(f)
		for index, action := range []string{"stop", "start"} {
			id := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[index]
			if err := parent.changePower(action, id, parent.providerBoundary.ValidUntil, power); err != nil {
				return err
			}
		}
		respond := maintenanceRecoveryReceiptPeer(f, parent, "none")
		return parent.duringRecovery(f.owner, f.access, func(ctx context.Context, public ed25519.PublicKey, signed []byte,
			work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			return duringOriginalVMMaintenanceResumeSession(ctx, f.h, f.access, public, signed, f.clock,
				f.reads(func(context.Context) (net.Conn, error) {
					return maintenanceRecoveryBeginSSH(t, f, "none", &received, respond), nil
				}), work)
		}, func(child *maintenanceResumeController) error {
			escaped = child
			return child.recoverOriginalRestart(nil, f.owner, OriginalVMMaintenanceAdmissionOptions{}, 1<<20)
		})
	})
	if err == nil || escaped == nil || !escaped.failed || received.Load() != 4 || escaped.health == nil ||
		escaped.pitr != nil || escaped.recovery != nil || escaped.controllerCompleted {
		t.Fatal("recovery coordinator crossed byte-verification boundary", err, received.Load())
	}
	if escaped.recoverOriginalRestart(nil, f.owner, OriginalVMMaintenanceAdmissionOptions{}, 1<<20) == nil || received.Load() != 4 {
		t.Fatal("failed recovery coordinator retried")
	}
}
