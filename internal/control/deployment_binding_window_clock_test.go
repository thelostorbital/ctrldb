// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// The actor may publish a newer renewal at any moment. A freshness check that
// read the clock before loading the window would see that proof as not yet
// valid and stop owned work although ownership is continuous.
func TestDeploymentWindowFreshLoadsBeforeReadingClock(t *testing.T) {
	o, _, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	var armed atomic.Bool
	var binding *DeploymentOwnership
	var first OwnershipEvidence
	hook := func() time.Time {
		now := clock.Now()
		if armed.CompareAndSwap(true, false) {
			// A heartbeat renews and is published while this reading is taken.
			clock.Advance(OwnershipEvidenceReuse + time.Second)
			o.Ticker.(*controllableTicker).ticks <- clock.Now()
			if waitForWindow(t, binding, first.ObservedAt()).SHA256() == "" {
				t.Error("heartbeat did not publish a newer renewal")
			}
		}
		return now
	}
	binding, err = bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), hook)
	if err != nil {
		t.Fatal(err)
	}
	first = binding.last
	armed.Store(true)
	if !binding.windowFresh() {
		t.Fatal("continuous ownership refused because a renewal was published during the clock reading")
	}
	if w := binding.window.Load(); w == nil || !w.evidence.ObservedAt().After(first.ObservedAt()) {
		t.Fatal("fixture did not publish a newer renewal during the reading")
	}
}
