// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type seedReadReason string

func (r seedReadReason) Error() string            { return "synthetic store refusal" }
func (r seedReadReason) DiagnosticReason() string { return string(r) }

// The initial absence refusal names which check refused, from fixed text only
// (policy-latency 81ebe5ac on 87c1d22 reported the stage without its cause).
func TestPolicySeedAbsenceRefusalNamesTheRefusingCheck(t *testing.T) {
	ownedWork := fmt.Errorf("%w: %w", invalidBootstrapRecord("deployment provider work incomplete at provider callback; preserve evidence and investigate"), context.Canceled)
	for _, c := range []struct {
		name       string
		work, read error
		present    bool
		want       string
	}{
		{"present", ErrSeedIncompatible, nil, true, ": a policy seed object already exists"},
		{"refresh reason", ErrSeedIncompatible, fmt.Errorf("wrapped: %w", seedReadReason("full gate deadline")), false, ": policy seed read refused (custody refresh: full gate deadline)"},
		{"unlisted reason", ErrSeedIncompatible, seedReadReason("provider said something"), false, ": policy seed read refused"},
		{"plain read", ErrSeedIncompatible, errors.New("synthetic"), false, ": policy seed read refused"},
		{"owned work", ownedWork, nil, false, ": deployment provider work incomplete at provider callback; preserve evidence and investigate: context canceled"},
		{"other work", errors.New("synthetic provider text"), nil, false, ": ownership-bound work refused"},
		{"other bootstrap text", fmt.Errorf("%w: stale continuity CAS = %v", ErrInvalidBootstrapRecord, errors.New("synthetic provider text")), nil, false, ": ownership-bound work refused"},
		{"supervision stopped the read", invalidBootstrapRecord("deployment provider work incomplete at ownership renewal; preserve evidence and investigate"), errors.New("synthetic"), false, ": policy seed read refused; deployment provider work incomplete at ownership renewal; preserve evidence and investigate"},
		{"freshness", nil, nil, false, ": operation no longer current"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := policySeedAbsenceRefusal(c.work, c.read, c.present); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
