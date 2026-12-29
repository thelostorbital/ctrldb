// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"os"
	"testing"
	"time"
)

// Real staged-file custody cannot substitute for the missing native engine
// proof. Both entry points must refuse before invoking a mutating callback.
func TestPBMCurrentDiagnosticsPreserveNativeProofRefusal(t *testing.T) {
	for _, phase := range []string{"state", "engine"} {
		for _, interruption := range []string{"", "-deadline", "-cancelled"} {
			t.Run(phase+interruption, func(t *testing.T) {
				a, _ := pbmReceiptFixture(t)
				c := a.inputs.inputs.claim
				if phase == "engine" {
					owner := &EngineObservation{}
					a.job = &engineJob{owner: owner, authority: &creationAuthority{}}
					owner.currentJob = a.job
				}
				ctx := context.Background()
				switch interruption {
				case "-deadline":
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer cancel()
				case "-cancelled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				}
				calls := 0
				callback := func(*Claim) error { calls++; return nil }
				stage, err := a.withCurrentStage(ctx, callback)
				if err != errEngineInstall || stage != phase+interruption || a.withCurrent(ctx, callback) != err {
					t.Fatalf("changed refusal: stage=%q error=%v", stage, err)
				}
				if calls != 0 || c.active != "mdb-pbm-init" {
					t.Fatal("missing native proof reached callback or released claim")
				}
				if !validStorageFailureStage("storage-records-" + stage) {
					t.Fatal("bounded diagnostic rejected")
				}
				for _, name := range []string{"pbm.storage.protection.json", "pbm.storage.admission.json", "pbm.storage.intent.json", "pbm.storage.result.json"} {
					if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
						t.Fatal("refusal wrote storage evidence")
					}
				}
			})
		}
	}
}
