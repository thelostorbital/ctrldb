// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"errors"
	"fmt"
	"testing"
)

func TestOwnershipFailureDiagnosticDiscardsUnknownErrorText(t *testing.T) {
	for _, err := range []error{nil, errors.New("sensitive-provider-payload"), errControllerOwnership} {
		if OwnershipFailureStage(err) != "" {
			t.Fatal("unknown error became a diagnostic")
		}
	}
	err := ownershipFailureDiagnostic{stage: "refresh-issue", end: "session-stream-read"}
	if err.Error() != errControllerOwnership.Error() || !errors.Is(err, errControllerOwnership) || OwnershipFailureStage(fmt.Errorf("wrapped: %w", err)) != "refresh-issue" || OwnershipSessionEnd(fmt.Errorf("wrapped: %w", err)) != "session-stream-read" || OwnershipSessionEnd(errors.New("session-stream-read")) != "" {
		t.Fatal("fixed diagnostic changed the ownership error contract")
	}
}
