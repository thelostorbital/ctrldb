// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

//go:embed deployment_status_read.py
var sdkDeploymentStatusProgram string

var errDeploymentStatus = errors.New("deployment status unavailable; preserve the operation records and investigate")

type statusMetricsTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	Instance      string `json:"instance"`
	InstanceID    string `json:"instanceId"`
	Zone          string `json:"zone"`
	At            string `json:"at"`
}

func (t statusMetricsTarget) valid() bool {
	at, err := time.Parse(time.RFC3339Nano, t.At)
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && teardownDecimalID.MatchString(t.ProjectNumber) && networkNamePattern.MatchString(t.Instance) && validNetworkID(t.InstanceID) && hostDiskZonePattern.MatchString(t.Zone) && err == nil && !at.IsZero() && strings.HasSuffix(t.At, "Z")
}

type statusVM struct {
	Exists    bool   `json:"exists"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Zone      string `json:"zone"`
	CreatedAt string `json:"createdAt"`
	State     string `json:"state"`
}

type statusMetric struct {
	Metric     string            `json:"metric"`
	Labels     map[string]string `json:"labels"`
	ObservedAt time.Time         `json:"observedAt"`
	Value      *float64          `json:"value"`
}

type statusMetrics struct {
	statusMetricsTarget
	Schema string         `json:"schema"`
	VM     *statusVM      `json:"vm"`
	Points []statusMetric `json:"points"`
}

const statusCPUMetric = "compute.googleapis.com/instance/cpu/utilization"

func statusMetricKey(metric string, labels map[string]string) (string, bool) {
	key := ""
	var values []string
	switch metric {
	case hostoperation.MetricPrefix + "check_status":
		key, values = "check", []string{"mongodb_primary", "pbm_agent", "pbm_storage", "pitr_running"}
	case hostoperation.MetricPrefix + "age_seconds":
		key, values = "check", []string{"backup", "backup_run", "pitr_lag"}
	case hostoperation.MetricPrefix + "filesystem_used_percent":
		key, values = "mount", []string{"root", "data"}
	case hostoperation.MetricPrefix + "automation_last_exit", hostoperation.MetricPrefix + "automation_heartbeat":
		key, values = "unit", []string{hostoperation.HealthUnitLabel, hostoperation.BackupUnitLabel}
	case statusCPUMetric:
		return metric, len(labels) == 1 && networkNamePattern.MatchString(labels["instance_name"])
	case hostoperation.MetricPrefix + "memory_used_percent", hostoperation.MetricPrefix + "tls_days_remaining", hostoperation.MetricPrefix + "backup_last_exit":
		return metric, len(labels) == 0
	default:
		return "", false
	}
	return metric + "/" + labels[key], len(labels) == 1 && slices.Contains(values, labels[key])
}

func parseStatusMetrics(raw []byte, target statusMetricsTarget) (statusMetrics, error) {
	var w statusMetrics
	if !target.valid() || len(raw) > 256<<10 || decodeVersionJSON(raw, &w) != nil || w.Schema != "DeploymentHealthMetricsV1" || w.statusMetricsTarget != target || w.VM == nil || w.Points == nil || len(w.Points) > 20 {
		return statusMetrics{}, errDeploymentStatus
	}
	at, _ := time.Parse(time.RFC3339Nano, target.At)
	vm := w.VM
	if vm.Exists {
		created, err := time.Parse(time.RFC3339Nano, vm.CreatedAt)
		if !validNetworkID(vm.ID) || !networkNamePattern.MatchString(vm.Name) || vm.Zone != target.Zone || err != nil || created.IsZero() || created.After(at) || !slices.Contains([]string{"PROVISIONING", "STAGING", "RUNNING", "STOPPING", "SUSPENDING", "SUSPENDED", "TERMINATED", "REPAIRING"}, vm.State) {
			return statusMetrics{}, errDeploymentStatus
		}
	} else if *vm != (statusVM{}) || len(w.Points) != 0 {
		return statusMetrics{}, errDeploymentStatus
	}
	if (vm.ID != target.InstanceID || vm.Name != target.Instance) && len(w.Points) != 0 {
		return statusMetrics{}, errDeploymentStatus
	}
	seen := map[string]bool{}
	for _, point := range w.Points {
		key, ok := statusMetricKey(point.Metric, point.Labels)
		_, offset := point.ObservedAt.Zone()
		limit := time.Hour
		if point.Metric == hostoperation.MetricPrefix+"backup_last_exit" {
			limit = 36 * time.Hour
		}
		if point.Metric == statusCPUMetric && point.Labels["instance_name"] != target.Instance {
			return statusMetrics{}, errDeploymentStatus
		}
		if !ok || seen[key] || point.Value == nil || math.IsNaN(*point.Value) || math.IsInf(*point.Value, 0) || point.ObservedAt.IsZero() || offset != 0 || point.ObservedAt.After(at) || at.Sub(point.ObservedAt) > limit {
			return statusMetrics{}, errDeploymentStatus
		}
		value := *point.Value
		switch point.Metric {
		case hostoperation.MetricPrefix + "check_status", hostoperation.MetricPrefix + "automation_heartbeat":
			if value != 0 && value != 1 {
				return statusMetrics{}, errDeploymentStatus
			}
		case hostoperation.MetricPrefix + "filesystem_used_percent", hostoperation.MetricPrefix + "memory_used_percent":
			if value < 0 || value > 100 {
				return statusMetrics{}, errDeploymentStatus
			}
		case hostoperation.MetricPrefix + "tls_days_remaining":
			if value != math.Trunc(value) {
				return statusMetrics{}, errDeploymentStatus
			}
		default:
			if value < 0 {
				return statusMetrics{}, errDeploymentStatus
			}
		}
		seen[key] = true
	}
	return w, nil
}

// StatusCheck is an observed value and its current interpretation. Missing
// telemetry is unknown; it can never inherit a previous healthy result.
type StatusCheck struct {
	Name       string     `json:"name"`
	State      string     `json:"state"`
	Detail     string     `json:"detail"`
	Value      *float64   `json:"value,omitempty"`
	Unit       string     `json:"unit,omitempty"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
}

func statusHealthChecks(w statusMetrics, now time.Time) []StatusCheck {
	points := map[string]statusMetric{}
	for _, point := range w.Points {
		key, _ := statusMetricKey(point.Metric, point.Labels)
		points[key] = point
	}
	type check struct {
		name, key, unit string
		threshold       float64
		less, warn      bool
		fresh           time.Duration
	}
	checks := []check{
		{"mongodb-primary", "check_status/mongodb_primary", "indicator", 1, true, false, monitoringHeartbeatFresh},
		{"pbm-agent", "check_status/pbm_agent", "indicator", 1, true, false, monitoringHeartbeatFresh},
		{"backup-storage", "check_status/pbm_storage", "indicator", 1, true, false, monitoringHeartbeatFresh},
		{"pitr-running", "check_status/pitr_running", "indicator", 1, true, false, monitoringHeartbeatFresh},
		{"pitr-lag", "age_seconds/pitr_lag", "seconds", 900, false, false, monitoringHeartbeatFresh},
		{"backup-age", "age_seconds/backup", "seconds", 129600, false, false, monitoringHeartbeatFresh},
		{"scheduled-backup-age", "age_seconds/backup_run", "seconds", 108000, false, false, monitoringHeartbeatFresh},
		{"root-disk-usage", "filesystem_used_percent/root", "percent", 80, false, true, monitoringHeartbeatFresh},
		{"data-disk-usage", "filesystem_used_percent/data", "percent", 80, false, true, monitoringHeartbeatFresh},
		{"memory-usage", "memory_used_percent", "percent", 90, false, true, monitoringHeartbeatFresh},
		{"tls-expiry", "tls_days_remaining", "days", 60, true, true, monitoringHeartbeatFresh},
		{"health-probe", "automation_last_exit/ctrldb-health.service", "exit-code", 0, false, false, monitoringHeartbeatFresh},
		{"scheduled-backup-result", "backup_last_exit", "exit-code", 0, false, false, 30 * time.Hour},
		{"cpu-usage", statusCPUMetric, "fraction", .85, false, true, monitoringHeartbeatFresh},
	}
	result := make([]StatusCheck, 0, len(checks))
	for _, spec := range checks {
		key := spec.key
		if key != statusCPUMetric {
			key = hostoperation.MetricPrefix + key
		}
		point, ok := points[key]
		got := StatusCheck{Name: spec.name, State: "unknown", Detail: "no metric was observed for the original VM", Unit: spec.unit}
		if ok {
			got.Value, got.ObservedAt = point.Value, &point.ObservedAt
			got.Detail = "the newest metric is stale or from the future"
			if !now.Before(point.ObservedAt) && now.Sub(point.ObservedAt) <= spec.fresh {
				got.State, got.Detail = "healthy", "the latest value is within the status threshold"
				value := *point.Value
				// Ages continue increasing between host publications.
				if spec.unit == "seconds" {
					value += now.Sub(point.ObservedAt).Seconds()
				}
				if (!spec.less && value > spec.threshold) || (spec.less && value < spec.threshold) {
					got.State, got.Detail = "failed", "the latest value crosses the status threshold"
					if spec.warn {
						got.State = "warning"
					}
					if spec.name == "tls-expiry" && value < 14 {
						got.State = "failed"
					}
				}
			}
		}
		result = append(result, got)
	}
	return result
}
