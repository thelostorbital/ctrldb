// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "testing"

// Legacy allow/deny-only evidence must never pass the boundary-aware reader.
func TestTroubleshooterRejectsLegacyCombinedDecision(t *testing.T) {
	for _, raw := range []string{
		backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"),
		backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED"),
		backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED"),
		`{"access":"GRANTED","errors":[]}`,
		`{"overallAccessState":"CAN_ACCESS"}`,
	} {
		if _, err := parseIAMContext([]byte(raw), testIAMContextTarget()); err == nil {
			t.Fatal("legacy evidence admitted")
		}
	}
}
