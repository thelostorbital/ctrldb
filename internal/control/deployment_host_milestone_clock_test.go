// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"testing"
	"time"
)

// An ownership observation may complete while a milestone check waits for the
// owner. Its evidence is observed after any clock reading taken before the
// snapshot; the check must not refuse a current milestone because of that.
func TestHostMilestoneCurrentAcceptsObservationDuringCheck(t *testing.T) {
	a, prepared, _, _, clock := deploymentAdmissionFixture(t)
	if _, _, err := a.IssueAdmission(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	a.owner.mu.Lock()
	before := a.owner.last.ObservedAt()
	a.owner.mu.Unlock()
	armed := true
	var checked time.Time
	a.clock = func() time.Time {
		now := clock.Now()
		if armed {
			armed = false
			checked = now
			// Past the actor's renewal reuse, so the observation renews.
			clock.Advance(OwnershipEvidenceReuse + time.Second)
			if _, err := a.owner.Observe(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		return now
	}
	if !a.milestoneCurrent() {
		t.Fatal("current milestone refused after an observation completed during the check")
	}
	a.owner.mu.Lock()
	after := a.owner.last.ObservedAt()
	a.owner.mu.Unlock()
	if checked.IsZero() || !after.After(before) || !after.After(checked) {
		t.Fatal("fixture did not record newer evidence during the check", before, checked, after)
	}
}
