// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func statusMetricsFixture() (statusMetricsTarget, statusMetrics, time.Time) {
	at := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	target := statusMetricsTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789012", Instance: "example-vm", InstanceID: "987654321", Zone: "us-central1-a", At: at.Format(time.RFC3339Nano)}
	value := 0.0
	w := statusMetrics{statusMetricsTarget: target, Schema: "DeploymentHealthMetricsV1", VM: &statusVM{Exists: true, ID: target.InstanceID, Name: target.Instance, Zone: target.Zone, CreatedAt: at.Add(-time.Hour).Format(time.RFC3339Nano), State: "RUNNING"}, Points: []statusMetric{{Metric: statusCPUMetric, Labels: map[string]string{"instance_name": target.Instance}, ObservedAt: at.Add(-time.Minute), Value: &value}}}
	return target, w, at
}

func TestStatusMetricsAcceptsZeroAndCPUBurst(t *testing.T) {
	for _, value := range []float64{0, 1.2} {
		target, w, _ := statusMetricsFixture()
		w.Points[0].Value = &value
		raw, _ := json.Marshal(w)
		got, err := parseStatusMetrics(raw, target)
		if err != nil || *got.Points[0].Value != value {
			t.Fatal("valid CPU observation refused", err)
		}
	}
}

func TestStatusMetricsRejectsAmbiguousOrForeignEvidence(t *testing.T) {
	for _, fault := range []string{"target", "label", "missing-label", "missing-value", "future", "old", "duplicate", "foreign-vm", "absent-with-points", "unknown-state", "unknown-field", "duplicate-field", "trailing", "invalid-indicator"} {
		t.Run(fault, func(t *testing.T) {
			target, w, at := statusMetricsFixture()
			switch fault {
			case "target":
				w.ProjectNumber = "111"
			case "label":
				w.Points[0].Labels["instance_name"] = "other-vm"
			case "missing-label":
				w.Points[0].Labels = nil
			case "missing-value":
				w.Points[0].Value = nil
			case "future":
				w.Points[0].ObservedAt = at.Add(time.Nanosecond)
			case "old":
				w.Points[0].ObservedAt = at.Add(-time.Hour - time.Nanosecond)
			case "duplicate":
				w.Points = append(w.Points, w.Points[0])
			case "foreign-vm":
				w.VM.ID = "111"
			case "absent-with-points":
				w.VM = &statusVM{}
			case "unknown-state":
				w.VM.State = "HEALTHY"
			case "invalid-indicator":
				value := 2.0
				w.Points[0] = statusMetric{Metric: hostoperation.MetricPrefix + "check_status", Labels: map[string]string{"check": "mongodb_primary"}, ObservedAt: at, Value: &value}
			}
			raw, _ := json.Marshal(w)
			switch fault {
			case "unknown-field":
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			case "duplicate-field":
				raw = append([]byte(`{"schema":"DeploymentHealthMetricsV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			}
			if _, err := parseStatusMetrics(raw, target); err == nil {
				t.Fatal("unusable evidence accepted")
			}
		})
	}
}

func TestStatusHealthMissingStaleThresholdAndAge(t *testing.T) {
	_, w, at := statusMetricsFixture()
	cases := []struct {
		name, metric, label, valueLabel string
		value                           float64
		age                             time.Duration
		state                           string
	}{
		{"cpu-usage", statusCPUMetric, "instance_name", "example-vm", .85, 0, "healthy"},
		{"cpu-usage", statusCPUMetric, "instance_name", "example-vm", .86, 0, "warning"},
		{"cpu-usage", statusCPUMetric, "instance_name", "example-vm", 0, 16 * time.Minute, "unknown"},
		{"mongodb-primary", "check_status", "check", "mongodb_primary", 0, 0, "failed"},
		{"mongodb-primary", "check_status", "check", "mongodb_primary", 1, 0, "healthy"},
		{"tls-expiry", "tls_days_remaining", "", "", 13, 0, "failed"},
		{"tls-expiry", "tls_days_remaining", "", "", 14, 0, "warning"},
		{"tls-expiry", "tls_days_remaining", "", "", 60, 0, "healthy"},
		{"pitr-lag", "age_seconds", "check", "pitr_lag", 890, 20 * time.Second, "failed"},
		{"scheduled-backup-result", "backup_last_exit", "", "", 0, 29 * time.Hour, "healthy"},
		{"scheduled-backup-result", "backup_last_exit", "", "", 0, 31 * time.Hour, "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name+tc.state, func(t *testing.T) {
			metric := tc.metric
			if !strings.Contains(metric, "googleapis.com/") {
				metric = hostoperation.MetricPrefix + metric
			}
			labels := map[string]string{}
			if tc.label != "" {
				labels[tc.label] = tc.valueLabel
			}
			w.Points = []statusMetric{{Metric: metric, Labels: labels, Value: &tc.value, ObservedAt: at.Add(-tc.age)}}
			checks := statusHealthChecks(w, at)
			if len(checks) != 14 {
				t.Fatal("missing checks")
			}
			for _, check := range checks {
				expected := "unknown"
				if check.Name == tc.name {
					expected = tc.state
				}
				if check.State != expected {
					t.Fatalf("%s got %s want %s", check.Name, check.State, expected)
				}
			}
		})
	}
}
