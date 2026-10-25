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
	err := ownershipFailureDiagnostic{"refresh-issue"}
	if err.Error() != errControllerOwnership.Error() || !errors.Is(err, errControllerOwnership) || OwnershipFailureStage(fmt.Errorf("wrapped: %w", err)) != "refresh-issue" {
		t.Fatal("fixed diagnostic changed the ownership error contract")
	}
}
