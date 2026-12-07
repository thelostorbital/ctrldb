// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func admittedDeployment(t *testing.T) (*deploymentHostAdmission, ed25519.PrivateKey, *hostAdmissionGate, *coordinatorClock) {
	t.Helper()
	return admittedHostMode(t, "")
}
func admittedHostMode(t *testing.T, mode string) (*deploymentHostAdmission, ed25519.PrivateKey, *hostAdmissionGate, *coordinatorClock) {
	t.Helper()
	a, p, key, gate, clock := hostAdmissionFixtureMode(t, mode)
	document, signature, err := a.IssueAdmission(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	if err := a.BeforeDispatch(context.Background(), p, document, signature); err != nil {
		t.Fatal(err)
	}
	if err := a.RecordClaim(context.Background(), hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: strings.Repeat("d", 64)}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	return a, key, gate, clock
}
func ownershipAck(a *deploymentHostAdmission, document []byte, sequence uint64) hostoperation.ControllerOwnershipAcknowledgement {
	sum := sha256.Sum256(document)
	return hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: a.claim, Sequence: sequence, ProofSHA256: hex.EncodeToString(sum[:])}
}
func TestDeploymentHostRefreshSignsSameClaimAndPersistsSequentialProofs(t *testing.T) {
	a, key, gate, clock := admittedDeployment(t)
	origin := a.issuedEvidence.SHA256()
	for sequence := uint64(1); sequence <= 2; sequence++ {
		document, signature, err := a.IssueOwnership(context.Background(), a.claim, origin, sequence)
		if err != nil {
			t.Fatal(err)
		}
		var proof hostoperation.ControllerOwnershipProof
		if !ed25519.Verify(key.Public().(ed25519.PublicKey), document, signature) || json.Unmarshal(document, &proof) != nil || proof.ClaimSHA256 != a.claim || proof.AdmissionOwnershipSHA256 != origin || proof.Sequence != sequence || proof.OwnershipSHA256 != a.refresh.evidence.SHA256() || proof.ValidUntil.After(a.expires) {
			t.Fatal("unbound proof")
		}
		clock.Advance(time.Second)
		if err := a.BeforeOwnership(context.Background(), document, signature); err != nil {
			t.Fatal(err)
		}
		if err := a.RecordOwnership(context.Background(), ownershipAck(a, document, sequence)); err != nil {
			t.Fatal(err)
		}
		if a.sequence != sequence || a.refresh != nil || !a.until.Equal(proof.ValidUntil) {
			t.Fatal("unacknowledged window advanced")
		}
		for _, kind := range []string{"intent", "result"} {
			path := filepath.Join(a.directory.path, fmt.Sprintf("host-admission-%s.ownership.%020d.%s.json", a.operation, sequence, kind))
			if _, err := readPrivateFile(path, 128<<10); err != nil {
				t.Fatal("missing durable refresh record", err)
			}
		}
		clock.Advance(time.Second)
	}
	if gate.calls != 6 || len(a.records) != 6 {
		t.Fatal("fresh authority checks or durable records missing")
	}
}
func TestDeploymentHostRefreshRefusesDriftAndNeverReissues(t *testing.T) {
	for _, fault := range []string{"wrong-claim", "wrong-origin", "wrong-sequence", "denied", "gap", "pending", "edited-document", "revoked", "canceled", "existing-intent", "wrong-ack", "expired-ack", "replay"} {
		t.Run(fault, func(t *testing.T) {
			a, _, gate, clock := admittedDeployment(t)
			claim, origin, sequence := a.claim, a.issuedEvidence.SHA256(), uint64(1)
			switch fault {
			case "wrong-claim":
				claim = strings.Repeat("e", 64)
			case "wrong-origin":
				origin = strings.Repeat("e", 64)
			case "wrong-sequence":
				sequence = 2
			case "denied":
				gate.deny = true
			case "gap":
				clock.Advance(OwnershipEvidenceValidity)
			}
			document, signature, err := a.IssueOwnership(context.Background(), claim, origin, sequence)
			if fault == "wrong-claim" || fault == "wrong-origin" || fault == "wrong-sequence" || fault == "denied" || fault == "gap" {
				if err == nil || document != nil || signature != nil {
					t.Fatal("invalid proof issued")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if fault == "pending" {
					_, _, err = a.IssueOwnership(context.Background(), claim, origin, sequence)
				} else {
					clock.Advance(time.Second)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					switch fault {
					case "edited-document":
						document[0] ^= 1
					case "revoked":
						gate.deny = true
					case "canceled":
						cancel()
					case "existing-intent":
						path := filepath.Join(a.directory.path, fmt.Sprintf("host-admission-%s.ownership.%020d.intent.json", a.operation, sequence))
						if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					err = a.BeforeOwnership(ctx, document, signature)
					if fault == "wrong-ack" || fault == "expired-ack" || fault == "replay" {
						if err != nil {
							t.Fatal(err)
						}
						ack := ownershipAck(a, document, sequence)
						if fault == "wrong-ack" {
							ack.ProofSHA256 = strings.Repeat("0", 64)
						}
						if fault == "expired-ack" {
							clock.Advance(OwnershipEvidenceValidity)
						}
						err = a.RecordOwnership(ctx, ack)
						if fault == "replay" {
							if err != nil {
								t.Fatal(err)
							}
							err = a.RecordOwnership(ctx, ack)
						}
						if fault == "expired-ack" {
							path := filepath.Join(a.directory.path, fmt.Sprintf("host-admission-%s.ownership.%020d.result.json", a.operation, sequence))
							if _, readErr := readPrivateFile(path, 128<<10); readErr != nil {
								t.Fatal("late valid acknowledgement lost", readErr)
							}
						}
					}
				}
				if err == nil {
					t.Fatal("invalid refresh accepted")
				}
			}
			calls := gate.calls
			if _, _, err := a.IssueOwnership(context.Background(), a.claim, a.issuedEvidence.SHA256(), a.sequence+1); err == nil || gate.calls != calls {
				t.Fatal("failed refresh resumed")
			}
		})
	}
}
