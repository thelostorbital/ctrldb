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
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func TestMaintenancePhasesConsumePreparationStreamBeforeOwnedContinuation(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	for index, fault := range []string{"none", "unfinished", "stream error", "journal drift", "caller canceled", "after error", "after canceled", "owner stopped"} {
		t.Run(fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", 1700+index))
			f.access.ExpiresAt = f.clock().Add(5 * time.Minute).Truncate(time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var received atomic.Int32
			var oldContext context.Context
			var escaped *maintenanceControllerSession
			afterCalls := 0
			reads := maintenanceControllerReads{
				admission: func(context.Context) ([]byte, error) {
					return json.Marshal(struct {
						Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
						ValidUntil                                                  time.Time
					}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(time.Minute)})
				},
				during: func(callCtx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					err := duringOriginalVMMaintenanceSession(callCtx, f.h, f.access, public, signed, f.clock,
						f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, "none", &received), nil }),
						func(streamCtx context.Context, wire *hosttransport.MaintenanceSession) error {
							oldContext = streamCtx
							// A restart's open stream may outlive its certificate
							// (owner decision 2026-12-05) but not the 30-minute stage.
							deadline, ok := streamCtx.Deadline()
							if !ok || deadline.After(f.clock().Add(vmmaintenance.MaxRestartDuration)) {
								t.Error("preparation transport is not bounded by the restart stage")
								return errVMMaintenanceSession
							}
							return work(streamCtx, wire)
						})
					if err != nil {
						return err
					}
					switch fault {
					case "stream error":
						return errors.New("closed stream unverified")
					case "caller canceled":
						cancel()
					case "journal drift":
						if err := os.WriteFile(escaped.journal.path("challenge"), []byte(`{}`), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return nil
				},
			}
			raw, err := duringOwnedOriginalVMMaintenancePhases(ctx, f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
				func(s *maintenanceControllerSession) error {
					escaped = s
					return prepareStoppedPowerFixture(f, s, fault != "unfinished")
				}, func(s *maintenanceControllerSession) error {
					afterCalls++
					deadline, ok := s.ctx.Deadline()
					if oldContext == nil || oldContext.Err() == nil || s.ctx.Err() != nil || s.wire != nil || s.current() || !ok || !deadline.After(f.access.ExpiresAt) || (deadline.Sub(s.until) < -time.Second || deadline.Sub(s.until) > time.Second) || len(s.journal.records["preparation-stream-closed"].data) == 0 {
						t.Fatal("owned continuation did not consume the bounded preparation stream")
					}
					switch fault {
					case "after error":
						return errors.New("continuation failed")
					case "after canceled":
						cancel()
					case "owner stopped":
						_ = f.manager.Stop(context.Background())
						select {
						case <-s.ctx.Done():
						case <-time.After(12 * time.Second):
							t.Fatal("owner loss did not cancel continuation")
						}
					}
					return nil
				})
			if escaped == nil || !escaped.failed || escaped.current() || escaped.providerCurrent() {
				t.Fatal("session escaped its owner callback")
			}
			if fault == "none" {
				if err != nil || len(raw) == 0 || afterCalls != 1 {
					t.Fatal("valid phases refused", err, afterCalls)
				}
			} else {
				if err == nil || len(raw) != 0 {
					t.Fatal("failed phase accepted")
				}
				if fault != "after error" && fault != "after canceled" && fault != "owner stopped" && afterCalls != 0 {
					t.Fatal("failed preparation reached continuation")
				}
			}
		})
	}
}
