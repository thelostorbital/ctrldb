// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"testing"
	"time"
)

// A series outside the created descriptors would be rejected by the provider
// or silently create an unreviewed type; both break the reviewed alerts.
func TestEveryPublishedSeriesMatchesACreatedDescriptor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	series, complete := healthSeries(monitoringFixture(now), now)
	if !complete {
		t.Fatal("fixture incomplete")
	}
	series = append(series, backupOutcomeSeries(bootIdentityFixture(), true, now)...)
	types := map[string]bool{}
	for _, s := range series {
		if !conformsToDescriptor(s) {
			t.Fatalf("series %s has no matching descriptor", s.Metric.Type)
		}
		types[s.Metric.Type] = true
	}
	for _, d := range MetricDescriptors() {
		if !types[d.Type] {
			t.Fatalf("descriptor %s is never published", d.Type)
		}
	}
	drift := series[0]
	drift.Metric.Labels = map[string]string{"extra": "x"}
	if conformsToDescriptor(drift) {
		t.Fatal("undeclared label accepted")
	}
}
