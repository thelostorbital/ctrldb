// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func TestMaintenanceResumeSessionBindsOriginalProviderIdentity(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	signed, err := f.owner.SignedVMMaintenanceHostRequest(context.Background(), f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "signature", "foreign project", "profile", "pin", "post-open project", "canceled", "long access", "callback error", "callback cancellation"} {
		t.Run(fault, func(t *testing.T) {
			var received atomic.Int32
			connects, identities, callbacks := 0, 0, 0
			reads := f.reads(func(context.Context) (net.Conn, error) {
				connects++
				return maintenanceSessionSSH(t, f, "", &received, true), nil
			})
			identity := reads.identity
			reads.identity = func(ctx context.Context) (string, error) {
				identities++
				if fault == "foreign project" || (fault == "post-open project" && identities == 2) {
					return "999", nil
				}
				return identity(ctx)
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
			var escaped *hosttransport.MaintenanceSession
			err := duringOriginalVMMaintenanceResumeSession(ctx, f.h, access, f.key.Public().(ed25519.PublicKey), wire, f.clock, reads,
				func(ctx context.Context, session *hosttransport.MaintenanceSession) error {
					callbacks++
					escaped = session
					challenge, err := session.Challenge()
					if err != nil || challenge.Schema != "HostMaintenanceResumeChallengeV1" || identities != 2 || ctx.Err() != nil {
						t.Fatal("controller entered without fresh recovery identity")
					}
					if fault == "callback error" {
						return errVMMaintenanceSession
					}
					if fault == "callback cancellation" {
						cancel()
					}
					return nil
				})
			if (err == nil) != (fault == "none") || received.Load() != 0 {
				t.Fatal("wrong recovery admission decision or effect sent", err)
			}
			entered := fault == "none" || fault == "callback error" || fault == "callback cancellation"
			if entered {
				if callbacks != 1 || connects != 1 || escaped == nil {
					t.Fatal("valid identity never reached controller")
				}
				if _, err := escaped.Challenge(); err == nil {
					t.Fatal("transport escaped callback lifetime")
				}
			} else if callbacks != 0 || (fault != "post-open project" && connects != 0) {
				t.Fatal("invalid identity reached controller or SSH")
			}
		})
	}
}

func TestMaintenanceResumeSessionRejectsStopBeforeProviderReads(t *testing.T) {
	f := newMaintenanceSessionFixture(t)
	signed, err := f.owner.SignedVMMaintenanceHostRequest(context.Background(), f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	reads := f.reads(func(context.Context) (net.Conn, error) { calls++; return nil, errVMMaintenanceSession })
	reads.identity = func(context.Context) (string, error) { calls++; return "", errVMMaintenanceSession }
	stopReviewCtx, stopReview := context.WithTimeout(context.Background(), 5*time.Minute)
	defer stopReview()
	err = duringOriginalVMMaintenanceResumeSession(stopReviewCtx, f.h, f.access, f.key.Public().(ed25519.PublicKey), signed, f.clock, reads,
		func(context.Context, *hosttransport.MaintenanceSession) error { calls++; return nil })
	if err == nil || calls != 0 {
		t.Fatal("stop review reached recovery provider/session boundary")
	}
}
