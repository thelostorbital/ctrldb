// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestInitializedHostOwnsConnectionContextUntilClose(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	claim := &Claim{}
	claim.record.Request.ExpiresAt = time.Now().Add(time.Minute)
	ctx, state := newInitializedHost(parent, claim, netip.MustParseAddr("192.0.2.10"))
	if ctx.Err() != nil || state.claim != claim {
		t.Fatal("returned host lost its original connection lifetime or claim")
	}
	if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(claim.record.Request.ExpiresAt) {
		t.Fatal("connection lifetime escaped the original claim deadline")
	}
	state.Close()
	if ctx.Err() != context.Canceled || parent.Err() != nil {
		t.Fatal("closing the host must cancel its connection, not its parent")
	}
	state.Close()
}

func TestInitializedHostConnectionContextRetainsParentAndDeadlineFences(t *testing.T) {
	for _, cause := range []string{"parent canceled", "claim expired", "parent expired"} {
		t.Run(cause, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			claim := &Claim{}
			claim.record.Request.ExpiresAt = time.Now().Add(time.Minute)
			if cause == "claim expired" {
				claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
			}
			if cause == "parent expired" {
				var stop context.CancelFunc
				parent, stop = context.WithDeadline(parent, time.Now().Add(-time.Second))
				defer stop()
			}
			ctx, state := newInitializedHost(parent, claim, netip.Addr{})
			defer state.Close()
			if cause == "parent canceled" {
				cancel()
			}
			if ctx.Err() == nil {
				t.Fatal("retained connection outlived its authority")
			}
		})
	}
}

func TestInitializationRefusesMissingOrUnverifiedNativeClaimWithoutWrites(t *testing.T) {
	for _, kind := range []string{"nil", "empty", "non-native", "consumed", "canceled", "nil context"} {
		t.Run(kind, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			c := &Claim{root: root}
			ctx := context.Background()
			switch kind {
			case "nil":
				c = nil
			case "empty":
				c = &Claim{}
			case "consumed":
				c.nativeKernelChecked = true
				c.initializationAttempted = true
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil context":
				ctx = nil
			}
			got, err := c.Initialize(ctx, InitializationInputs{})
			if err == nil || got != nil {
				t.Fatal("invalid initialization admitted")
			}
			if InitializationFailureStage(err) != "admission" {
				t.Fatal("rejected initialization lost its bounded failure stage")
			}
			entries, err := os.ReadDir(root.Name())
			if err != nil || len(entries) != 0 {
				t.Fatal("rejected initialization wrote host state", err)
			}
		})
	}
}

func TestInitializedHostCloseRetainsClaimAndClosesInReverseOnce(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := os.WriteFile(root.Name()+"/"+claimName, []byte("original durable fence"), 0600); err != nil {
		t.Fatal(err)
	}
	var order []int
	state := &InitializedHost{claim: &Claim{root: root}, closeHandles: []func(){func() { order = append(order, 1) }, func() { order = append(order, 2) }, func() { order = append(order, 3) }}}
	var group sync.WaitGroup
	for range 8 {
		group.Go(state.Close)
	}
	group.Wait()
	if len(order) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1 {
		t.Fatal("handle teardown reordered or repeated", order)
	}
	data, err := root.ReadFile(claimName)
	if err != nil || string(data) != "original durable fence" {
		t.Fatal("close removed durable fence", err)
	}
	if _, err := state.ConfigureStorage(context.Background(), host.PBMStorageConfiguration{}, nil); err == nil {
		t.Fatal("closed initialization authorized storage")
	}
}

func TestInitializedHostConfigureRefusesZeroAndConcurrentClosedHandle(t *testing.T) {
	var missing *InitializedHost
	if _, err := missing.ConfigureStorage(context.Background(), host.PBMStorageConfiguration{}, nil); err == nil {
		t.Fatal("nil handle admitted")
	}
	state := &InitializedHost{}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			_, err := state.ConfigureStorage(context.Background(), host.PBMStorageConfiguration{}, nil)
			if err == nil {
				t.Error("empty state admitted")
			}
		})
	}
	group.Go(state.Close)
	group.Wait()
}

// Failure and closure tests are local only. The complete successful native
// coordinator is exercised by TestNativeClaimedEnginePreparation on an explicitly
// owned disposable host, never by injecting a fake mutation implementation.

func TestInitializationHeartbeatReceiptRejectsMissingOrClosedState(t *testing.T) {
	for _, state := range []*InitializedHost{nil, {}, {closed: true}} {
		receipt, err := state.HeartbeatReceipt(context.Background())
		if err == nil || receipt != (PBMHeartbeatReceipt{}) {
			t.Fatal("incomplete handle returned heartbeat")
		}
	}
}

func TestPBMCollectionAndIndexFailuresRemainInvestigationOutcomes(t *testing.T) {
	for _, reason := range []string{"pbm_collection_unverified", "pbm_index_unverified", "pbm_indexes_unverified"} {
		result := ScriptResult{Schema: "HostScriptResultV1", Script: "mdb-pbm-init", OK: false, MutationAttempted: true, Outcome: "requires_investigation", Reason: reason}
		for _, fault := range []string{"none", "wrong exit", "no mutation", "verified outcome", "success"} {
			t.Run(reason+"/"+fault, func(t *testing.T) {
				candidate := result
				code := 11
				switch fault {
				case "wrong exit":
					code = 10
				case "no mutation":
					candidate.MutationAttempted = false
				case "verified outcome":
					candidate.Outcome = "verified"
				case "success":
					candidate.OK = true
				}
				data, err := json.Marshal(candidate)
				if err != nil {
					t.Fatal(err)
				}
				_, err = parseResult(data, "mdb-pbm-init", code)
				if (err == nil) != (fault == "none") {
					t.Fatal("unsafe PBM failure interpretation", err)
				}
			})
		}
	}
}
