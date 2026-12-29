// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// Only duringWork's own fixed message is echoed, including a lapsed ownership
// proof, which still matches DeadlineExceeded for existing callers.
func TestOwnedWorkFailureEchoesOnlyFixedText(t *testing.T) {
	owned := invalidBootstrapRecord("deployment provider work incomplete at provider execution; preserve evidence and investigate")
	lapsed := fmt.Errorf("%w: %w", owned, errOwnershipProofLapsed)
	if !errors.Is(lapsed, context.DeadlineExceeded) {
		t.Fatal("lapsed ownership proof no longer matches DeadlineExceeded")
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{errors.New("synthetic provider text"), ""},
		{fmt.Errorf("%w: synthetic provider text", ErrInvalidBootstrapRecord), ""},
		{owned, "deployment provider work incomplete at provider execution; preserve evidence and investigate"},
		{lapsed, "deployment provider work incomplete at provider execution; preserve evidence and investigate: ownership proof lapsed during work: context deadline exceeded"},
	} {
		if got := OwnedWorkFailure(c.err); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}
