// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// A release that failed before any lock-store step refused is named from fixed
// text only (live preparation 1b4cc7d5 reported "lock release" alone).
func TestOwnershipReleaseFailureNamesTheCause(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "no release record"},
		{fmt.Errorf("wrapped: %w", context.DeadlineExceeded), "deadline"},
		{context.Canceled, "canceled"},
		{fmt.Errorf("%w: synthetic provider text", control.ErrInvalidBootstrapRecord), "ownership state"},
		{fmt.Errorf("%w: ownership manager stopped", control.ErrInvalidStoreRequest), "ownership manager"},
		{control.ErrPreconditionFailed, "generation changed"},
		{errDeploymentLockInsert, "store"},
		{errors.New("synthetic provider text"), "store"},
	} {
		if got := ownershipReleaseFailure(c.err); got != c.want {
			t.Errorf("%v: got %q, want %q", c.err, got, c.want)
		}
	}
}

// The gate keeps its own refusal and otherwise records the failed write step.
func TestLockStoreRefusalNoteKeepsTheGateRefusal(t *testing.T) {
	s := &releasedDeploymentStorage{}
	s.noteLockStoreRefusal("readback")
	if s.refusal != "lock write > readback" {
		t.Fatalf("got %q", s.refusal)
	}
	s.refusal = "terminal intent"
	s.noteLockStoreRefusal("dispatch")
	if s.refusal != "terminal intent" {
		t.Fatalf("gate refusal replaced: %q", s.refusal)
	}
}
