// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// An open restart preparation stream outlives its login certificate (owner
// decision 2026-12-05): commands are bounded by the restart stage and the
// signed request, not by the certificate, which only had to admit the stream.
func TestRestartPreparationCommandsOutliveCredential(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	f.access.ExpiresAt = f.clock().Add(50 * time.Second).Truncate(time.Second)
	var received atomic.Int32
	var paused bool
	var afterCalls int
	var failure string
	reads := maintenanceControllerReads{
		admission: func(context.Context) ([]byte, error) {
			return json.Marshal(struct {
				Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
				ValidUntil                                                  time.Time
			}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(20 * time.Second)})
		},
		during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			return duringOriginalVMMaintenanceSession(ctx, f.h, f.access, public, signed, f.clock,
				f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, "none", &received), nil }), work)
		},
	}
	_, err := duringOwnedOriginalVMMaintenancePhases(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
		func(s *maintenanceControllerSession) error {
			if !s.requestUntil.After(f.access.ExpiresAt) || !s.until.After(f.access.ExpiresAt) {
				failure = "fixture did not separate credential and operation deadlines"
				return errVMMaintenanceSession
			}
			if err := s.begin(s.restartDeadline()); err != nil {
				return err
			}
			deadline := s.restartDeadline()
			if !deadline.After(f.access.ExpiresAt) || deadline.After(s.requestUntil) || deadline.After(s.until) {
				failure = fmt.Sprintf("preparation deadline %s not bounded by the request and stage (credential %s)", deadline, f.access.ExpiresAt)
				return errVMMaintenanceSession
			}
			if _, err := s.pausePITR(deadline); err != nil {
				failure = fmt.Sprintf("bounded pause rejected by real transport: %v", err)
				return err
			}
			paused = true
			for _, expired := range []time.Time{{}, f.clock(), f.clock().Add(-time.Second)} {
				s.preparationUntil = expired
				if !s.restartDeadline().IsZero() {
					failure = "missing or expired preparation deadline admitted another command"
					return errVMMaintenanceSession
				}
			}
			// Stop at this test's boundary; no provider stop/start is authorized.
			return errVMMaintenanceSession
		}, func(*maintenanceControllerSession) error { afterCalls++; return nil })
	if failure != "" || err == nil || !paused || received.Load() != 2 || afterCalls != 0 {
		t.Fatal("preparation did not keep its stage bound and stop before provider work", err, paused, received.Load(), afterCalls, failure)
	}
}
