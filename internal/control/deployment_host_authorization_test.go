// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"testing"
	"time"
)

func TestDeploymentHostAuthorizationWindow(t *testing.T) {
	for _, renewal := range []bool{false, true} {
		for _, fault := range []string{"short", "missing", "expired", "shrunk"} {
			t.Run(map[bool]string{false: "admission", true: "renewal"}[renewal]+"/"+fault, func(t *testing.T) {
				a, prepared, _, gate, clock := deploymentAdmissionFixture(t)
				if renewal {
					a, _, gate, clock = admittedDeployment(t)
				}
				until := clock.Now().Add(5 * time.Second)
				if fault == "missing" {
					until = time.Time{}
				}
				if fault == "expired" {
					until = clock.Now()
				}
				gate.deadline = &until
				var document, signature []byte
				var err error
				if renewal {
					document, signature, err = a.IssueOwnership(context.Background(), a.claim, a.issuedEvidence.SHA256(), 1)
				} else {
					document, signature, err = a.IssueAdmission(context.Background(), prepared)
				}
				if fault == "missing" || fault == "expired" {
					if err == nil || len(document) != 0 || len(signature) != 0 || !a.lost {
						t.Fatal("invalid deadline issued authority")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				var wire struct{ ValidUntil time.Time }
				if json.Unmarshal(document, &wire) != nil || !wire.ValidUntil.Equal(until) {
					t.Fatal("signed proof outlived authorization")
				}
				clock.Advance(time.Second)
				if fault == "shrunk" {
					until = clock.Now().Add(time.Second)
				}
				if renewal {
					err = a.BeforeOwnership(context.Background(), document, signature)
				} else {
					err = a.BeforeDispatch(context.Background(), prepared, document, signature)
				}
				if fault == "shrunk" {
					if err == nil || !a.lost {
						t.Fatal("shortened authority admitted old signature")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if renewal {
					err = a.RecordOwnership(context.Background(), ownershipAck(a, document, 1))
				} else {
					err = a.RecordClaim(context.Background(), hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"})
				}
				if err != nil || !a.until.Equal(until) {
					t.Fatal("acknowledgement extended authorization", err)
				}
			})
		}
	}
}
func TestDeploymentHostProtectionCannotOutliveAuthorization(t *testing.T) {
	for _, stage := range []string{"issue", "dispatch"} {
		t.Run(stage, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			until := a.clock().Add(5 * time.Second)
			if stage == "issue" {
				g.deadline = &until
			}
			document, signature, err := a.IssueProtection(context.Background(), "escrow")
			if stage == "issue" {
				if err == nil || len(document) != 0 || len(signature) != 0 || !a.lost {
					t.Fatal("overlong permit issued")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			g.deadline = &until
			calls := g.calls
			if err = a.BeforeProtection(context.Background(), "escrow", document, signature); err == nil || !a.lost || g.calls != calls+1 || g.revalidated != 0 {
				t.Fatal("overlong permit dispatched or deadline check not reached")
			}
		})
	}
}
