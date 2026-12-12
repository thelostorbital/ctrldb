// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type slowOwnershipAuthority struct {
	ownershipExchangeAuthority
	stallSecond bool
}

func (a *slowOwnershipAuthority) IssueOwnership(ctx context.Context, claim, origin string, sequence uint64) ([]byte, []byte, error) {
	a.issued++
	if sequence == 2 && a.stallSecond {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	observed := time.Now().UTC()
	proof := ControllerOwnershipProof{"HostControllerOwnershipV1", claim, origin, strings.Repeat("f", 64), sequence, observed, observed.Add(1500 * time.Millisecond)}
	// Model provider reads and signing consuming part of the immutable proof
	// window. A subsequent exchange fits only if scheduling accounts for them.
	timer := time.NewTimer(600 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-timer.C:
	}
	document, _ := json.Marshal(proof)
	return document, ed25519.Sign(a.key, document), nil
}

func TestOwnershipRenewalAccountsForExchangeDuration(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		name := "slow provider"
		if stalled {
			name = "stalled provider still expires"
		}
		t.Run(name, func(t *testing.T) {
			claim, key := controllerClaimFixture(t)
			server, client := net.Pipe()
			parent, closeHost := context.WithCancel(context.Background())
			defer closeHost()
			channel := &ControllerChannel{ctx: parent, cancel: closeHost, conn: server, claim: claim, done: make(chan struct{})}
			go channel.receiveRefreshes()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			a := &slowOwnershipAuthority{ownershipExchangeAuthority: ownershipExchangeAuthority{key: key, cancel: cancel}, stallSecond: stalled}
			admission := InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: claim.record.Request, OwnershipSHA256: claim.controller.origin, ObservedAt: claim.controller.observedAt, ValidUntil: claim.controller.until}
			out := AdmissionExchangeOutcome{continuity: &controllerContinuity{stream: client, key: key.Public().(ed25519.PublicKey), admission: admission, claim: claim.Digest()}}
			started := time.Now()
			if out.MaintainOwnership(ctx, a) == nil {
				t.Fatal("interrupted exchange claimed completion")
			}
			channel.Close()
			want := 2
			if stalled {
				want = 1
				if time.Since(started) > 3*time.Second {
					t.Fatal("stalled refresh exceeded the original proof window")
				}
			}
			claim.mu.Lock()
			sequence, lost := claim.controller.sequence, claim.controller.lost
			claim.mu.Unlock()
			if a.recorded != want || sequence != uint64(want) || !lost {
				t.Fatalf("acknowledged=%d host sequence=%d lost=%v; want %d and fenced", a.recorded, sequence, lost, want)
			}
			issued := a.issued
			if out.MaintainOwnership(context.Background(), a) == nil || a.issued != issued {
				t.Fatal("failed continuity was reused")
			}
			if _, err := claim.root.Stat(claimName); err != nil {
				t.Fatal("original claim was removed", err)
			}
		})
	}
}
