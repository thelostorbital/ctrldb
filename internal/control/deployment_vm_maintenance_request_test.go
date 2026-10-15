// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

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
