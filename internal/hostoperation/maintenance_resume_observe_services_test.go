// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"testing"
	"time"
)

func TestMaintenanceResumeObservationRequiresConcreteLiveCustody(t *testing.T) {
	s, _, _ := resumeRecoveryFixture(t)
	_, _, receipt := resumeServiceEvidenceFixture(t)
	s.serviceReceipts[0] = receipt
	until := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	var absent *maintenanceResumedObservationAuthority
	if absent.RevalidateResumedObservation(context.Background(), receipt, until) == nil {
		t.Fatal("nil authority admitted observation")
	}
	for _, index := range []int{-1, 0, 1, 2} {
		a := &maintenanceResumedObservationAuthority{session: s, index: index}
		if a.RevalidateResumedObservation(context.Background(), receipt, until) == nil {
			t.Fatal("plain historical receipt admitted observation", index)
		}
	}
	if s.reobserveServices(context.Background()) == nil || !s.failed ||
		len(s.journal.records) != 9 || noMaintenanceFence(s.root) {
		t.Fatal("missing native custody advanced or released recovery")
	}
}
