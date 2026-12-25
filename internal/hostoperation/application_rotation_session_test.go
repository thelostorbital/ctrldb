// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestApplicationRotationCustodyOwnerRequiresLatestContinuousObservation(t *testing.T) {
	_, proof, _, _, review := rotationReviewFixture(t)
	wire := rotationRequestFixture(t, review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, wire), review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	target := proof.Configuration().Control
	previous := maintenanceLockObservation{target, request.prior, request.binding, wire.LockGeneration, review.CreatedAt, review.CreatedAt.Add(30 * time.Second)}
	now := review.CreatedAt.Add(2 * time.Second)
	for _, renewed := range []bool{false, true} {
		next := previous
		next.observedAt = now
		next.validUntil = now.Add(30 * time.Second)
		if renewed {
			r, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRenewedRequest(t, wire)), now)
			if err != nil {
				t.Fatal(err)
			}
			next.held, next.generation = r.prior, r.request.LockGeneration
		}
		if !rotationOwnerContinues(previous, next, request, now) {
			t.Fatal("legitimate ownership refused", renewed)
		}
		if rotationOwnerContinues(next, previous, request, now) {
			t.Fatal("provider observation rollback accepted")
		}
		for _, fault := range []string{"generation", "target", "review", "future", "expired-next", "expired-prior", "request"} {
			t.Run(fault, func(t *testing.T) {
				before, after, r := previous, next, request
				switch fault {
				case "generation":
					if renewed {
						after.generation = before.generation
					} else {
						after.generation = "1001"
					}
				case "target":
					after.target.BucketGeneration = "123456"
				case "review":
					after.review.OperationID = "op-bbbbbbbbbbbbbbbb"
				case "future":
					after.observedAt = now.Add(time.Second)
				case "expired-next":
					after.validUntil = now
				case "expired-prior":
					before.validUntil = now
				case "request":
					r.request.ValidUntil = now
				}
				if rotationOwnerContinues(before, after, r, now) {
					t.Fatal("ownership discontinuity accepted")
				}
			})
		}
	}
}

func TestApplicationRotationCustodyCannotReviveAfterMissingNativeAuthority(t *testing.T) {
	root, _, _, _, review := rotationReviewFixture(t)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRequestFixture(t, review)), review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	address := automationGateTestAddress(t)
	gate, err := listenAutomationGate(context.Background(), address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &ApplicationRotationCustody{ctx: ctx, cancel: cancel, root: root, request: request, gate: gate}
	t.Cleanup(func() {
		if s.Close() != nil {
			t.Error("close")
		}
	})
	before, err := os.ReadDir(root.Name())
	if err != nil {
		t.Fatal(err)
	}
	if s.Revalidate(context.Background()) == nil || !s.failed {
		t.Fatal("missing native custody accepted")
	}
	// Even reinstating apparently usable fields must not clear a prior refusal.
	s.native = &bootHostCustody{}
	if s.Refresh(context.Background(), nil) == nil || s.Revalidate(context.Background()) == nil || !s.failed {
		t.Fatal("failed handle revived")
	}
	after, err := os.ReadDir(root.Name())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read-only refusal wrote host files", err)
	}
	firstClose, secondClose := s.Close(), s.Close()
	if firstClose != nil || secondClose != nil || ctx.Err() == nil || gate.check(context.Background()) == nil {
		t.Fatal("close did not revoke custody")
	}
	replacement, err := listenAutomationGate(context.Background(), address)
	if err != nil {
		t.Fatal("local gate leaked", err)
	}
	if err := replacement.close(); err != nil {
		t.Fatal(err)
	}
	if s.Revalidate(context.Background()) == nil || s.Refresh(context.Background(), nil) == nil {
		t.Fatal("closed handle revived")
	}
	var absent *ApplicationRotationCustody
	if absent.Close() != nil || absent.Revalidate(context.Background()) == nil || absent.Refresh(context.Background(), nil) == nil {
		t.Fatal("nil custody")
	}
}

func TestApplicationRotationCustodyPublicEntryRequiresRealEnrolledNativeHost(t *testing.T) {
	_, _, _, _, review := rotationReviewFixture(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if root.Close() != nil {
			t.Error("root close")
		}
	})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if writeEnrollmentFile(root, "controller-session.pub", public) != nil {
		t.Fatal("key fixture")
	}
	digest := sha256.Sum256(public)
	pin := hex.EncodeToString(digest[:])
	request := rotationRequestBytes(t, rotationRequestFixture(t, review))
	raw, err := json.Marshal(ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", request, ed25519.Sign(private, ApplicationRotationSigningBytes(request))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyApplicationRotationEnvelope(root, pin, raw, time.Now().UTC()); err != nil {
		t.Fatal("signed fixture", err)
	}
	before, err := os.ReadDir(root.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"missing native host", "nil context", "canceled", "nil root", "unsigned"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, envelope := root, raw
			switch fault {
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "nil root":
				r = nil
			case "unsigned":
				envelope = request
			}
			got, err := RetainEnrolledApplicationRotation(ctx, r, nil, "", pin, envelope)
			if got != nil || err != ErrApplicationRotationRequest {
				if got != nil {
					_ = got.Close()
				}
				t.Fatal("unauthorized session", err)
			}
		})
	}
	after, err := os.ReadDir(root.Name())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("failed admission wrote records", err)
	}
}
