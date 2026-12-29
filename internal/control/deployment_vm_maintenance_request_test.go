// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type maintenanceRequestSigner struct {
	public ed25519.PublicKey
	sign   func([]byte) ([]byte, error)
}

func (s *maintenanceRequestSigner) Public() crypto.PublicKey {
	return append(ed25519.PublicKey(nil), s.public...)
}

func (s *maintenanceRequestSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("unexpected signing mode")
	}
	return s.sign(message)
}

func TestMaintenanceExternalSignerCannotOutliveOwnershipOrRequest(t *testing.T) {
	for _, fault := range []string{"none", "request expired", "approval expired", "lost", "stopped", "canceled", "clock rollback", "wrong key", "wrong pin", "signing error"} {
		t.Run(fault, func(t *testing.T) {
			a, review := vmMaintenanceApprovalFixture(t)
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
					clock.Advance(hostoperation.MaintenanceRequestLifetime)
				case "approval expired":
					clock.Advance(30 * time.Minute)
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
				case "signing error":
					return nil, errors.New("private signer detail")
				}
				return ed25519.Sign(key, message), nil
			}}
			evidence, err := DuringSignedVMMaintenanceHostStage(ctx, owner, a, signer, pin, clock.Now().Add(time.Minute), func(_ context.Context, raw []byte) error {
				hostCalls++
				var envelope hostoperation.MaintenanceEnvelope
				if json.Unmarshal(raw, &envelope) != nil || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
					return errors.New("external signer did not authenticate the exact request")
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

func TestVMMaintenanceHostRequestUsesLiveApprovedOwner(t *testing.T) {
	for _, fault := range []string{"none", "nil owner", "canceled", "expired", "lost", "stopped", "foreign approval"} {
		t.Run(fault, func(t *testing.T) {
			a, r := vmMaintenanceApprovalFixture(t)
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
				clock.Advance(30 * time.Minute)
			case "lost":
				owner.mu.Lock()
				owner.lost = true
				owner.mu.Unlock()
			case "stopped":
				stopDeploymentManager(t, manager)
			case "foreign approval":
				r.OperationID = "op-ffffffffffffffff"
				raw, _ := json.Marshal(r)
				digest, _ := r.SHA256()
				a, err = PrepareVMMaintenanceApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := owner.VMMaintenanceHostRequest(ctx, a)
			if fault != "none" {
				if err == nil || raw != nil {
					t.Fatal("unsafe request emitted", err)
				}
				return
			}
			parsed, err := hostoperation.ParseMaintenanceRequest(raw, clock.Now())
			if err != nil || parsed.SHA256() == "" {
				t.Fatal("host rejected approved live request", err)
			}
			var request hostoperation.MaintenanceRequest
			if json.Unmarshal(raw, &request) != nil {
				t.Fatal("request encoding")
			}
			if request.ValidUntil.After(owner.last.ValidUntil()) || request.ValidUntil.After(a.ValidUntil()) || request.ApprovalSHA256 != a.Scope().EnvelopeSHA256 || string(request.Lock) != string(owner.last.handle.Bytes) {
				t.Fatal("request exceeds observed owner")
			}
			if _, err := hostoperation.ParseMaintenanceRequest(raw, request.ValidUntil); err == nil {
				t.Fatal("expired request accepted")
			}
			// Caller-owned returned bytes cannot mutate either the approval or owner.
			raw[0] = '!'
			again, err := owner.VMMaintenanceHostRequest(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hostoperation.ParseMaintenanceRequest(again, clock.Now()); err != nil {
				t.Fatal("request aliased owner", err)
			}
			public, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(public)
			pin := hex.EncodeToString(sum[:])
			signed, err := owner.SignedVMMaintenanceHostRequest(ctx, a, key, pin)
			if err != nil {
				t.Fatal("signed current owner request", err)
			}
			var envelope hostoperation.MaintenanceEnvelope
			if json.Unmarshal(signed, &envelope) != nil || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
				t.Fatal("controller did not sign the exact request")
			}
			if _, err := hostoperation.ParseMaintenanceRequest(envelope.Request, clock.Now()); err != nil {
				t.Fatal("signed request not fresh", err)
			}
			// The newest-renewal request makes no new observation: it carries
			// exactly the renewal the owner already holds, within its expiry.
			held, ok := owner.Newest()
			if !ok {
				t.Fatal("owner holds no current renewal")
			}
			newest, err := owner.SignedNewestVMMaintenanceHostRequest(ctx, a, key, pin)
			if err != nil {
				t.Fatal("signed newest owner request", err)
			}
			var newestEnvelope hostoperation.MaintenanceEnvelope
			var newestRequest hostoperation.MaintenanceRequest
			if json.Unmarshal(newest, &newestEnvelope) != nil || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(newestEnvelope.Request), newestEnvelope.Signature) ||
				json.Unmarshal(newestEnvelope.Request, &newestRequest) != nil {
				t.Fatal("controller did not sign the exact newest request")
			}
			if after, ok := owner.Newest(); !ok || after.SHA256() != held.SHA256() || string(newestRequest.Lock) != string(held.handle.Bytes) || newestRequest.ValidUntil.After(held.ValidUntil()) {
				t.Fatal("newest request observed again or exceeds the held renewal")
			}
			if _, err := hostoperation.ParseMaintenanceRequest(newestEnvelope.Request, clock.Now()); err != nil {
				t.Fatal("newest request not fresh", err)
			}
			if signed, err := owner.SignedNewestVMMaintenanceHostRequest(ctx, a, key, hex.EncodeToString(make([]byte, 32))); err == nil || signed != nil {
				t.Fatal("foreign enrollment pin signed a newest request")
			}
			if signed, err := owner.SignedVMMaintenanceHostRequest(ctx, a, key, hex.EncodeToString(make([]byte, 32))); err == nil || signed != nil {
				t.Fatal("foreign enrollment pin signed")
			}
			broken := append(ed25519.PrivateKey(nil), key...)
			broken[ed25519.SeedSize] ^= 1
			if signed, err := owner.SignedVMMaintenanceHostRequest(ctx, a, broken, pin); err == nil || signed != nil {
				t.Fatal("invalid private key signed")
			}
			calls := 0
			evidence, err := DuringSignedVMMaintenanceHostStage(ctx, owner, a, key, pin, clock.Now().Add(time.Minute), func(callCtx context.Context, raw []byte) error {
				calls++
				var command hostoperation.MaintenanceEnvelope
				if callCtx.Err() != nil || json.Unmarshal(raw, &command) != nil || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(command.Request), command.Signature) {
					t.Error("host exchange received unauthenticated request")
				}
				return nil
			})
			if err != nil || calls != 1 || !evidence.FreshAt(clock.Now()) {
				t.Fatal("owned signed exchange", err, calls)
			}
			calls = 0
			if _, err := DuringSignedVMMaintenanceHostStage(ctx, owner, a, broken, pin, clock.Now().Add(time.Minute), func(context.Context, []byte) error {
				calls++
				return nil
			}); err == nil || calls != 0 {
				t.Fatal("untrusted key reached host exchange")
			}
		})
	}
}
