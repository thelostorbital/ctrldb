// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"
	"time"
)

func TestOwnershipExchangeDistinguishesCancellationWithoutResuming(t *testing.T) {
	for _, fault := range []string{"disconnect", "malformed", "parent", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			claim, key := controllerClaimFixture(t)
			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			admission := InitializationAdmission{Request: claim.record.Request, OwnershipSHA256: claim.controller.origin, ObservedAt: claim.controller.observedAt, ValidUntil: claim.controller.until}
			if fault == "deadline" {
				admission.ValidUntil = time.Now().Add(500 * time.Millisecond)
			}
			peerDone := make(chan struct{})
			go func() {
				defer close(peerDone)
				if _, err := readControllerFrame(server); err != nil {
					return
				}
				switch fault {
				case "disconnect":
					_ = server.Close()
				case "malformed":
					_, _ = server.Write([]byte{0, 0, 0, 0})
				case "parent":
					cancel()
				}
			}()
			a := &ownershipExchangeAuthority{key: key, cancel: cancel}
			out := AdmissionExchangeOutcome{continuity: &controllerContinuity{stream: client, key: key.Public().(ed25519.PublicKey), admission: admission, claim: claim.Digest()}}
			err := out.MaintainOwnership(ctx, a)
			<-peerDone
			want := map[string]string{"disconnect": "refresh-stream-read", "malformed": "refresh-stream-read", "parent": "refresh-canceled", "deadline": "refresh-deadline"}[fault]
			if !errors.Is(err, errControllerOwnership) || OwnershipFailureStage(err) != want {
				t.Fatalf("stage=%q want=%q error=%v", OwnershipFailureStage(err), want, err)
			}
			// Who ended the session: the stream (host or tunnel), the parent, or
			// the controller closing the stream at its own refresh deadline.
			end := map[string]string{"disconnect": "session-stream-read", "malformed": "session-stream-read", "parent": "session-canceled", "deadline": "session-controller-closed"}[fault]
			if OwnershipSessionEnd(err) != end {
				t.Fatalf("session end=%q want=%q", OwnershipSessionEnd(err), end)
			}
			if a.issued != 1 || a.before != 1 || a.recorded != 0 || a.observed != 0 {
				t.Fatal("failed exchange recorded success or dispatched again")
			}
			if out.MaintainOwnership(context.Background(), a) == nil || a.issued != 1 {
				t.Fatal("failed exchange resumed")
			}
			if _, err := claim.root.Stat(claimName); err != nil {
				t.Fatal("failure removed durable claim", err)
			}
		})
	}
}

func TestOwnershipCancellationCauseNeverExposesParentText(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("sensitive remote diagnostic"))
	if got := ownershipCancellationStage(ctx, "refresh"); got != "refresh-canceled" {
		t.Fatal("unrecognized cancellation cause escaped", got)
	}
}
