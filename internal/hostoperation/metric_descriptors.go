// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import "slices"

// MetricPrefix is the only custom metric namespace the host writes.
const MetricPrefix = "custom.googleapis.com/ctrldb/"

// MetricDescriptor is one host-published gauge. The controller creates exactly
// these before alert policies reference them, because a policy cannot name a
// metric type that does not exist yet (the backup outcome first appears after
// the first nightly run).
type MetricDescriptor struct {
	Type   string
	Labels []string
}

// MetricDescriptors returns the closed set in a fixed order. Every series the
// host publishes is a DOUBLE GAUGE of one of these types with exactly the
// listed label keys.
func MetricDescriptors() []MetricDescriptor {
	return []MetricDescriptor{
		{MetricPrefix + "age_seconds", []string{"check"}},
		{MetricPrefix + "automation_heartbeat", []string{"unit"}},
		{MetricPrefix + "automation_last_exit", []string{"unit"}},
		{MetricPrefix + "backup_last_exit", nil},
		{MetricPrefix + "check_status", []string{"check"}},
		{MetricPrefix + "filesystem_used_percent", []string{"mount"}},
		{MetricPrefix + "heartbeat", []string{"vm"}},
		{MetricPrefix + "memory_used_percent", nil},
		{MetricPrefix + "tls_days_remaining", nil},
	}
}

func conformsToDescriptor(s monitoringSeries) bool {
	if s.MetricKind != "GAUGE" || s.ValueType != "DOUBLE" {
		return false
	}
	for _, d := range MetricDescriptors() {
		if d.Type != s.Metric.Type || len(d.Labels) != len(s.Metric.Labels) {
			continue
		}
		for key := range s.Metric.Labels {
			if !slices.Contains(d.Labels, key) {
				return false
			}
		}
		return true
	}
	return false
}
