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
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

func TestRestartRecoveryRetainsLiveRequestAtApprovalDeadline(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	_ = f.manager.Stop(context.Background())
	review := f.h.review
	review.OperationID = "op-0000000000001304"
	review.ValidUntil = f.clock().Add(40 * time.Second)
	h, err := readOriginalVMMaintenanceHistory(f.h.basis.source.directory, growthSourceJSON(t, review), f.clock())
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	f.approval, f.manager, f.owner = maintenanceSessionOwner(t, h, f.clock)
	var received atomic.Int32
	var reached, expiredRejected bool
	var failure string
	stage := "preparation"
	_, err = duringStoppedPowerFixture(t, context.Background(), f, true, func(parent *maintenanceControllerSession) error {
		stage = "power"
		power := maintenanceResumePowerIO(f)
		for index, action := range []string{"stop", "start"} {
			id := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[index]
			if err := parent.changePower(action, id, parent.providerBoundary.ValidUntil, power); err != nil {
				return err
			}
		}
		stage = "recovery admission"
		respond := maintenanceRecoveryReceiptPeer(f, parent, "none")
		return parent.duringRecovery(f.owner, f.access, func(ctx context.Context, public ed25519.PublicKey, signed []byte,
			work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			return duringOriginalVMMaintenanceResumeSession(ctx, f.h, f.access, public, signed, f.clock,
				f.reads(func(context.Context) (net.Conn, error) {
					return maintenanceRecoveryBeginSSH(t, f, "none", &received, respond), nil
				}), work)
		}, func(child *maintenanceResumeController) error {
			stage = "recovery work"
			if !child.requestUntil.Equal(f.approval.ValidUntil()) || child.requestUntil.Sub(f.clock()) >= restartRequestRenewalMargin {
				failure = "fixture did not reach the approval-capped refresh window"
				return errVMMaintenanceSession
			}
			if err := child.begin(child.restartDeadline()); err != nil {
				return err
			}
			before := child.request.SHA256()
			if err := child.refreshRestartIfNeeded(f.owner); err != nil {
				failure = "live approval-capped request was rejected by refresh coordinator"
				return err
			}
			if child.request.SHA256() != before || len(child.refreshDigests) != 0 || !child.requestUntil.Equal(f.approval.ValidUntil()) {
				failure = "capped request was replaced or extended"
				return errVMMaintenanceSession
			}
			if err := child.startEngine(child.restartDeadline()); err != nil {
				return err
			}
			reached = child.engine != nil
			child.requestUntil = f.clock()
			expiredRejected = child.refreshRestartIfNeeded(f.owner) != nil && child.startEngine(child.restartDeadline()) != nil
			return errors.New("checkpoint before service recovery")
		})
	})
	if err == nil || failure != "" || !reached || !expiredRejected || received.Load() != 2 {
		t.Fatal("approval-capped recovery did not preserve its live request and expiry", err, reached, expiredRejected, received.Load(), stage, failure)
	}
}

func TestRestartPreparationRefreshRespectsApprovalLimit(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	for index, capped := range []bool{true, false} {
		t.Run(fmt.Sprintf("capped=%t", capped), func(t *testing.T) {
			f := base
			review := f.h.review
			review.OperationID = fmt.Sprintf("op-%016x", 1404+index)
			if capped {
				review.ValidUntil = f.clock().Add(40 * time.Second)
			}
			h, err := readOriginalVMMaintenanceHistory(f.h.basis.source.directory, growthSourceJSON(t, review), f.clock())
			if err != nil {
				t.Fatal(err)
			}
			f.h = h
			f.approval, f.manager, f.owner = maintenanceSessionOwner(t, h, f.clock)
			var received atomic.Int32
			var paused, expiredRejected bool
			var failure string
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
			_, err = duringOwnedOriginalVMMaintenanceSession(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
				func(s *maintenanceControllerSession) error {
					if err := s.begin(s.restartDeadline()); err != nil {
						return err
					}
					before, beforeUntil := s.request.SHA256(), s.requestUntil
					remaining := s.requestUntil.Sub(f.clock())
					if remaining <= 0 || (remaining < restartRequestRenewalMargin) != capped {
						failure = "fixture did not enter expected refresh window"
						return errVMMaintenanceSession
					}
					if err := s.refreshRestartIfNeeded(f.owner); err != nil {
						failure = "refresh coordinator rejected live request"
						return err
					}
					if s.request.SHA256() != before || !s.requestUntil.Equal(beforeUntil) || (capped && !s.requestUntil.Equal(f.approval.ValidUntil())) {
						failure = "request changed without a useful refresh"
						return errVMMaintenanceSession
					}
					if _, err := s.pausePITR(s.restartDeadline()); err != nil {
						return err
					}
					paused = true
					s.clock = func() time.Time { return f.approval.ValidUntil() }
					expiredRejected = s.refreshRestartIfNeeded(f.owner) != nil
					if _, err := s.pausePITR(s.restartDeadline()); err == nil {
						expiredRejected = false
					}
					return errors.New("checkpoint before provider effects")
				})
			want := int32(2)
			if err == nil || failure != "" || !paused || !expiredRejected || received.Load() != want {
				t.Fatal("preparation refresh did not preserve approval and expiry", err, paused, expiredRejected, received.Load(), failure)
			}
		})
	}
}

// Live attempt 170: a renewal between the provider check and stop-services
// outlasted the check. Before a stop stage the request is renewed only when it
// cannot cover the stop chain, even inside the general renewal margin.
func TestRestartStopRenewsOnlyWhenRequestCannotCoverStopChain(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	_ = f.manager.Stop(context.Background())
	review := f.h.review
	review.OperationID = "op-0000000000001470"
	h, err := readOriginalVMMaintenanceHistory(f.h.basis.source.directory, growthSourceJSON(t, review), f.clock())
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	f.approval, f.manager, f.owner = maintenanceSessionOwner(t, h, f.clock)
	var received atomic.Int32
	var failure string
	var skipped, renewedShort bool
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
	_, err = duringOwnedOriginalVMMaintenanceSession(context.Background(), f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads,
		func(s *maintenanceControllerSession) error {
			if err := s.begin(s.restartDeadline()); err != nil {
				return err
			}
			held, heldUntil := s.request.SHA256(), s.requestUntil
			// Inside the general margin, yet enough for the stop chain.
			s.requestUntil = s.last.Add(restartRequestRenewalMargin - 10*time.Second)
			if s.requestUntil.After(heldUntil) || s.requestUntil.Sub(s.last) < restartStopChainAllowance {
				failure = "fixture did not enter the covered window"
				return errVMMaintenanceSession
			}
			if err := s.refreshRestartBeforeStop(f.owner); err != nil {
				failure = "covered request was refused"
				return err
			}
			skipped = s.request.SHA256() == held
			// Too little left for the stop chain: the general renewal runs.
			s.requestUntil = s.last.Add(restartStopChainAllowance - 10*time.Second)
			err := s.refreshRestartBeforeStop(f.owner)
			renewedShort = err != nil || s.request.SHA256() != held
			return errors.New("checkpoint before stop")
		})
	if err == nil || failure != "" || !skipped || !renewedShort {
		t.Fatal("stop-chain renewal rule", err, failure, skipped, renewedShort)
	}
}

// Live attempt 183: a renewal during the last provider check's VM read spent
// the check. The resumed session renews just before that read once the request
// is inside the wider allowance, which the general margin leaves alone.
func TestRestartRecoveryRenewsEarlierBeforeVMRead(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	_ = f.manager.Stop(context.Background())
	review := f.h.review
	review.OperationID = "op-0000000000001830"
	h, err := readOriginalVMMaintenanceHistory(f.h.basis.source.directory, growthSourceJSON(t, review), f.clock())
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	f.approval, f.manager, f.owner = maintenanceSessionOwner(t, h, f.clock)
	var received atomic.Int32
	var failure string
	var kept, renewed bool
	_, err = duringStoppedPowerFixture(t, context.Background(), f, true, func(parent *maintenanceControllerSession) error {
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
			if err := child.begin(child.restartDeadline()); err != nil {
				return err
			}
			held := child.request.SHA256()
			between := child.last.Add((restartRequestRenewalMargin + restartBeforeVMReadAllowance) / 2)
			if between.After(child.requestUntil) {
				failure = "fixture request is too short"
				return errVMMaintenanceSession
			}
			child.requestUntil = between
			if err := child.refreshRestartIfNeeded(f.owner); err != nil {
				failure = "request outside the general margin was refused"
				return err
			}
			kept = child.request.SHA256() == held && child.requestUntil.Equal(between)
			// The fixture's lock may not have been renewed since the held
			// request was signed; its refusal then still shows the renewal ran.
			err := child.refreshRestartWithin(f.owner, restartBeforeVMReadAllowance)
			renewed = err != nil || child.request.SHA256() != held
			return errors.New("checkpoint before provider reads")
		})
	})
	if err == nil || failure != "" || !kept || !renewed {
		t.Fatal("renewal before the VM read", err, failure, kept, renewed)
	}
}

// A request signed soon after another ends with it: the owner's latest lock
// renewal bounds both. The held request is then kept, not refused.
func TestMaintenanceRequestRenewalKeepsAnEquallyLongRequest(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	defer func() { _ = f.manager.Stop(context.Background()) }()
	signed, err := f.owner.SignedVMMaintenanceHostRequest(context.Background(), f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
	if err != nil {
		t.Fatal(err)
	}
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	if !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
		t.Fatal("request fixture")
	}
	for held, want := range map[time.Time]bool{
		request.ValidUntil: false, request.ValidUntil.Add(time.Second): false, request.ValidUntil.Add(-time.Nanosecond): true,
	} {
		if extendsMaintenanceRequest(signed, held) != want {
			t.Fatal("wrong renewal decision", request.ValidUntil, held)
		}
	}
	// refresh refuses an unreadable request by name.
	if !extendsMaintenanceRequest([]byte("{}"), request.ValidUntil) {
		t.Fatal("unreadable request silently kept")
	}
}
