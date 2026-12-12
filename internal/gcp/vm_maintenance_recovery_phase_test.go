// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestMaintenanceRecoveryPhaseConsumesVerifiedStart(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	for index, fault := range []string{"none", "no start", "stale start", "foreign owner", "expired provider", "journal drift", "expired operation", "clock reversed", "consumed", "repeated handoff", "owner stopped"} {
		t.Run(fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", 1900+index))
			var escaped *maintenanceRecoveryPhase
			checked := false
			var problem string
			_, err := duringStoppedPowerFixture(t, context.Background(), f, true, func(s *maintenanceControllerSession) error {
				power := maintenanceResumePowerIO(f)
				for i, action := range []string{"stop", "start"} {
					if fault == "no start" && action == "start" {
						break
					}
					id := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[i]
					if err := s.changePower(action, id, s.providerBoundary.ValidUntil, power); err != nil {
						problem = "power fixture failed"
						return err
					}
				}
				owner := f.owner
				switch fault {
				case "stale start":
					s.powerStarted.validUntil = f.clock()
				case "foreign owner":
					owner = base.owner
				case "expired provider":
					// The preparation's provider check admitted the host stop;
					// each power step had its own (owner decision 2026-12-05),
					// so its expiry no longer blocks the recovery handoff.
					s.providerBoundary.ValidUntil = f.clock()
				}
				phase, phaseErr := s.beginRecoveryPhase(owner)
				if fault == "expired provider" {
					checked = phaseErr == nil && phase != nil && !s.failed
					return errVMMaintenanceSession
				}
				if fault == "no start" || fault == "stale start" || fault == "foreign owner" {
					checked = phaseErr != nil && phase == nil && s.failed
					return errVMMaintenanceSession
				}
				if phaseErr != nil {
					problem = "valid handoff refused"
					return phaseErr
				}
				escaped = phase
				if s.providerCurrent() {
					problem = "power authority survived handoff"
					return errVMMaintenanceSession
				}
				if fault == "repeated handoff" {
					_, err := s.beginRecoveryPhase(owner)
					checked = err != nil && !phase.currentLocked()
					return errVMMaintenanceSession
				}
				// Expired predecessor proofs cannot authorize any further provider effects,
				// but the consumed start is retained by the independent recovery phase.
				later := f.clock().Add(3 * time.Minute)
				s.clock = func() time.Time { return later }
				if later.Before(s.requestUntil) || later.Before(s.providerBoundary.ValidUntil) || later.Before(s.powerStarted.validUntil) {
					problem = "predecessor proof fixture did not expire"
					return errVMMaintenanceSession
				}
				switch fault {
				case "journal drift":
					if err := os.WriteFile(s.journal.path("provider-start-outcome"), []byte(`{}`), 0600); err != nil {
						problem = "tamper fixture failed"
						return err
					}
				case "expired operation":
					phase.until = f.clock()
				case "clock reversed":
					s.clock = func() time.Time { return phase.started.Add(-time.Second) }
				case "consumed":
					phase.consumed = true
				case "owner stopped":
					_ = f.manager.Stop(context.Background())
					select {
					case <-s.ctx.Done():
					case <-time.After(12 * time.Second):
						problem = "owner loss did not cancel phase"
						return errVMMaintenanceSession
					}
				}
				s.mu.Lock()
				valid := phase.currentLocked()
				s.mu.Unlock()
				checked = valid == (fault == "none")
				return errVMMaintenanceSession
			})
			if err == nil || !checked || problem != "" {
				t.Fatal("recovery handoff boundary", fault, problem, err)
			}
			if escaped != nil {
				escaped.parent.mu.Lock()
				valid := escaped.currentLocked()
				escaped.parent.mu.Unlock()
				if valid {
					t.Fatal("recovery capability escaped owner callback")
				}
			}
		})
	}
}
