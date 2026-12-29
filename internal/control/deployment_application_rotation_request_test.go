// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestApplicationRotationExternalSignerCannotOutliveOwnershipOrRequest(t *testing.T) {
	for _, lifecycle := range []bool{false, true} {
		name := "preparation"
		if lifecycle {
			name = "lifecycle"
		}
		t.Run(name, func(t *testing.T) { testApplicationRotationExternalSignerCannotOutliveOwnershipOrRequest(t, lifecycle) })
	}
}

func testApplicationRotationExternalSignerCannotOutliveOwnershipOrRequest(t *testing.T, lifecycle bool) {
	for _, fault := range []string{"none", "request expired", "approval expired", "lost", "stopped", "canceled", "clock rollback", "wrong key", "wrong pin", "wrong domain", "signer panic", "signing error"} {
		t.Run(fault, func(t *testing.T) {
			a, review := rotationPreparationApprovalFixture(t)
			if lifecycle {
				a, review = rotationLifecycleApprovalFixture(t)
			}
			clock := &coordinatorClock{now: review.CreatedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), review.Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := fixtureHolderV2()
			holder.Account = review.Account
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(DeploymentAcquisitionOptions{
				Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t),
				Store: store, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test",
			}, clock.Now, ticker)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			owner, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			public, key, _ := ed25519.GenerateKey(rand.Reader)
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			digest := sha256.Sum256(public)
			pin := hex.EncodeToString(digest[:])
			if fault == "wrong pin" {
				pin = strings.Repeat("0", 64)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			signCalls, hostCalls := 0, 0
			signer := &maintenanceRequestSigner{public: public, sign: func(message []byte) ([]byte, error) {
				signCalls++
				switch fault {
				case "request expired":
					clock.Advance(hostoperation.ApplicationRotationRequestLifetime)
				case "approval expired":
					clock.Advance(review.ValidUntil.Sub(clock.Now()))
				case "lost":
					owner.mu.Lock()
					owner.lost = true
					owner.mu.Unlock()
				case "stopped":
					if err := manager.Stop(context.Background()); err != nil {
						return nil, err
					}
				case "canceled":
					cancel()
				case "clock rollback":
					clock.Advance(-time.Minute)
				case "wrong key":
					return ed25519.Sign(other, message), nil
				case "wrong domain":
					return ed25519.Sign(key, append([]byte("foreign-domain"), message...)), nil
				case "signer panic":
					panic("private signer detail")
				case "signing error":
					return nil, errors.New("private signer detail")
				}
				return ed25519.Sign(key, message), nil
			}}
			evidence, err := DuringSignedApplicationRotationHostStage(ctx, owner, a, signer, pin, clock.Now().Add(time.Minute), func(_ context.Context, raw []byte) error {
				hostCalls++
				var envelope hostoperation.ApplicationRotationEnvelope
				if json.Unmarshal(raw, &envelope) != nil || !ed25519.Verify(public, hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) {
					return errors.New("external signer did not authenticate the exact request")
				}
				var request hostoperation.ApplicationRotationRequest
				if json.Unmarshal(envelope.Request, &request) != nil {
					return errors.New("request encoding")
				}
				reviewBytes, err := json.Marshal(request.Review)
				if err != nil || !bytes.Equal(reviewBytes, a.PlanJSON()) {
					return errors.New("signed request changed approved scope or policy")
				}
				return nil
			})
			if fault == "none" {
				if err != nil || signCalls != 1 || hostCalls != 1 || !evidence.FreshAt(clock.Now()) {
					t.Fatal("valid external signing failed", err, signCalls, hostCalls)
				}
				return
			}
			wantSigns := 1
			if fault == "wrong pin" {
				wantSigns = 0
			}
			if err == nil || signCalls != wantSigns || hostCalls != 0 {
				t.Fatal("invalid signing reached host exchange or retried", err, signCalls, hostCalls)
			}
			if strings.Contains(err.Error(), "private signer detail") {
				t.Fatal("signer diagnostic escaped into control error")
			}
		})
	}
}

func TestApplicationRotationHostRequestUsesLiveApprovedOwner(t *testing.T) {
	for _, lifecycle := range []bool{false, true} {
		name := "preparation"
		if lifecycle {
			name = "lifecycle"
		}
		t.Run(name, func(t *testing.T) { testApplicationRotationHostRequestUsesLiveApprovedOwner(t, lifecycle) })
	}
}

func testApplicationRotationHostRequestUsesLiveApprovedOwner(t *testing.T, lifecycle bool) {
	for _, fault := range []string{"none", "nil owner", "canceled", "expired", "lost", "stopped", "foreign approval"} {
		t.Run(fault, func(t *testing.T) {
			a, r := rotationPreparationApprovalFixture(t)
			if lifecycle {
				a, r = rotationLifecycleApprovalFixture(t)
			}
			clock := &coordinatorClock{now: r.CreatedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), r.Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := fixtureHolderV2()
			holder.Account = r.Account
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t), Store: store, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}, clock.Now, ticker)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			owner, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil owner":
				owner = nil
			case "canceled":
				cancel()
			case "expired":
				clock.Advance(r.ValidUntil.Sub(clock.Now()))
			case "lost":
				owner.mu.Lock()
				owner.lost = true
				owner.mu.Unlock()
			case "stopped":
				stopDeploymentManager(t, manager)
			case "foreign approval":
				r.OperationID = "op-ffffffffffffffff"
				raw, _ := json.Marshal(r)
				digest, _ := hashJSON(r)
				a, err = prepareApplicationRotationApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt, r.Schema)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := owner.ApplicationRotationHostRequest(ctx, a)
			if fault != "none" {
				if err == nil || raw != nil {
					t.Fatal("unsafe request emitted", err)
				}
				return
			}
			parsed, err := hostoperation.ParseApplicationRotationRequest(raw, clock.Now())
			if err != nil || parsed.SHA256() == "" {
				t.Fatal("host rejected approved live request", err)
			}
			var request hostoperation.ApplicationRotationRequest
			if json.Unmarshal(raw, &request) != nil {
				t.Fatal("request encoding")
			}
			reviewBytes, marshalErr := json.Marshal(request.Review)
			if marshalErr != nil || !bytes.Equal(reviewBytes, a.PlanJSON()) {
				t.Fatal("host request changed approved scope or policy")
			}
			if request.ValidUntil.After(owner.last.ValidUntil()) || request.ValidUntil.After(a.ValidUntil()) || request.ApprovalSHA256 != a.Scope().EnvelopeSHA256 || string(request.Lock) != string(owner.last.handle.Bytes) {
				t.Fatal("request exceeds observed owner")
			}
			if _, err := hostoperation.ParseApplicationRotationRequest(raw, request.ValidUntil); err == nil {
				t.Fatal("expired request accepted")
			}
			// Caller-owned returned bytes cannot mutate either the approval or owner.
			raw[0] = '!'
			again, err := owner.ApplicationRotationHostRequest(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hostoperation.ParseApplicationRotationRequest(again, clock.Now()); err != nil {
				t.Fatal("request aliased owner", err)
			}
			public, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(public)
			pin := hex.EncodeToString(sum[:])
			signed, err := owner.SignedApplicationRotationHostRequest(ctx, a, key, pin)
			if err != nil {
				t.Fatal("signed current owner request", err)
			}
			var envelope hostoperation.ApplicationRotationEnvelope
			if json.Unmarshal(signed, &envelope) != nil || !ed25519.Verify(public, hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) {
				t.Fatal("controller did not sign the exact request")
			}
			if _, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, clock.Now()); err != nil {
				t.Fatal("signed request not fresh", err)
			}
			if signed, err := owner.SignedApplicationRotationHostRequest(ctx, a, key, hex.EncodeToString(make([]byte, 32))); err == nil || signed != nil {
				t.Fatal("foreign enrollment pin signed")
			}
			broken := append(ed25519.PrivateKey(nil), key...)
			broken[ed25519.SeedSize] ^= 1
			if signed, err := owner.SignedApplicationRotationHostRequest(ctx, a, broken, pin); err == nil || signed != nil {
				t.Fatal("invalid private key signed")
			}
			calls := 0
			evidence, err := DuringSignedApplicationRotationHostStage(ctx, owner, a, key, pin, clock.Now().Add(time.Minute), func(callCtx context.Context, raw []byte) error {
				calls++
				var command hostoperation.ApplicationRotationEnvelope
				if callCtx.Err() != nil || json.Unmarshal(raw, &command) != nil || !ed25519.Verify(public, hostoperation.ApplicationRotationSigningBytes(command.Request), command.Signature) {
					t.Error("host exchange received unauthenticated request")
				}
				return nil
			})
			if err != nil || calls != 1 || !evidence.FreshAt(clock.Now()) {
				t.Fatal("owned signed exchange", err, calls)
			}
			calls = 0
			if _, err := DuringSignedApplicationRotationHostStage(ctx, owner, a, broken, pin, clock.Now().Add(time.Minute), func(context.Context, []byte) error {
				calls++
				return nil
			}); err == nil || calls != 0 {
				t.Fatal("untrusted key reached host exchange")
			}
		})
	}
}
