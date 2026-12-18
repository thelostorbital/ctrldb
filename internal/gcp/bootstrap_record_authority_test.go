// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type blockedRecordPermissionProver struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (prover *blockedRecordPermissionProver) ProveStepPermissions(context.Context, bootstrap.CompiledPlan, string) (bootstrap.PermissionEvidence, error) {
	if prover.calls.Add(1) == 1 {
		close(prover.entered)
	}
	<-prover.release
	return bootstrap.PermissionEvidence{}, errors.New("permission observation failed")
}

func TestBootstrapRecordAuthorityCancellationWhilePermissionRefreshBusy(t *testing.T) {
	storage, _ := testStorageClient(t)
	plan := storagePermissionFixturePlan(t, true)
	prover := &blockedRecordPermissionProver{entered: make(chan struct{}), release: make(chan struct{})}
	authority := &bootstrapRecordAuthority{
		envelope: verifiedClaimEnvelope(t, plan), plan: plan, storage: storage,
		prover: prover, gate: make(chan struct{}, 1), proofs: make(map[string]bootstrap.PermissionEvidence),
	}
	first := make(chan error, 1)
	go func() {
		_, err := authority.sessionFor(context.Background(), "bootstrap-owner-election")
		first <- err
	}()
	defer func() {
		close(prover.release)
		if err := <-first; err == nil {
			t.Error("failed permission observation admitted a session")
		}
	}()
	<-prover.entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	second := make(chan error, 1)
	go func() {
		_, err := authority.sessionFor(ctx, "k2l-bootstrap-lock")
		second <- err
	}()
	select {
	case err := <-second:
		if err == nil {
			t.Fatal("canceled waiter admitted a session")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled record operation waited for another provider request")
	}
	if prover.calls.Load() != 1 {
		t.Fatal("canceled waiter dispatched a permission request")
	}
}
