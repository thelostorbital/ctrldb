// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import "errors"

// A local stage is retained without wrapping provider or peer error text.
type ownershipFailureDiagnostic struct{ stage string }

func (e ownershipFailureDiagnostic) Error() string { return errControllerOwnership.Error() }
func (e ownershipFailureDiagnostic) Unwrap() error { return errControllerOwnership }

// OwnershipFailureStage reports only the local protocol stage that failed.
// It conveys no authority and never returns provider or peer diagnostics.
func OwnershipFailureStage(err error) string {
	var failure ownershipFailureDiagnostic
	if errors.As(err, &failure) {
		return failure.stage
	}
	return ""
}
