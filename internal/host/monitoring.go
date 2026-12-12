// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// MonitoringTarget must be resolved from the original VM creation evidence.
// Rendering verifies syntax and scope, not provider custody.
type MonitoringTarget struct {
	ProjectNumber string `json:"projectNumber"`
	InstanceID    string `json:"instanceId"`
}

// Keys are the exact manifest email addresses; values are provider channel
// names. The installer must separately verify type, destination, enabled state,
// delivery and original ownership. A reference alone proves none of those.
type MonitoringChannels struct {
	Email  map[string]string `json:"email"`
	Mobile string            `json:"mobile"`
}

type monitoringPolicy struct {
	Check    string          `json:"check"`
	Critical bool            `json:"critical"`
	Body     json.RawMessage `json:"body"`
}

// MonitoringPolicies contains only desired creation bodies. No provider name,
// claim of installation/delivery or permission to overwrite existing policies.
type MonitoringPolicies struct {
	document []byte
	digest   string
}

func (v MonitoringPolicies) JSON() []byte   { return bytes.Clone(v.document) }
func (v MonitoringPolicies) SHA256() string { return v.digest }

var monitoringNumericID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

type alertShape struct {
	slug, metric, label, value, aligner string
	threshold                           float64
	duration                            string
	less, absent, critical              bool
}

// Phase-1 policies only. Reconciler, migration, automatic disk growth, public-CA
// and other deferred capabilities are not represented as installed protection.
func phaseOneAlerts() []alertShape {
	return []alertShape{
		{slug: "vm_heartbeat", metric: "heartbeat", duration: "900s", absent: true, critical: true},
		{slug: "cpu_pressure", metric: "compute.googleapis.com/instance/cpu/utilization", threshold: 0.85, duration: "900s", aligner: "ALIGN_MEAN"},
		// No vendor agent is installed: the host health publisher reports
		// memory and the root and data filesystems itself.
		{slug: "memory_pressure", metric: "memory_used_percent", threshold: 90, duration: "900s", aligner: "ALIGN_MEAN"},
		{slug: "filesystem_full", metric: "filesystem_used_percent", threshold: 80, duration: "600s", aligner: "ALIGN_MAX"},
		{slug: "mongodb_primary", metric: "check_status", label: "check", value: "mongodb_primary", threshold: 1, duration: "300s", aligner: "ALIGN_MIN", less: true, critical: true},
		{slug: "pbm_agent", metric: "check_status", label: "check", value: "pbm_agent", threshold: 1, duration: "600s", aligner: "ALIGN_MIN", less: true, critical: true},
		{slug: "pitr_stopped", metric: "check_status", label: "check", value: "pitr_running", threshold: 1, duration: "600s", aligner: "ALIGN_MIN", less: true, critical: true},
		{slug: "backup_stale", metric: "age_seconds", label: "check", value: "backup", threshold: 129600, duration: "300s", aligner: "ALIGN_MAX"},
		{slug: "pitr_lag", metric: "age_seconds", label: "check", value: "pitr_lag", threshold: 900, duration: "300s", aligner: "ALIGN_MAX"},
		{slug: "backup_failed", metric: "backup_last_exit", threshold: 0, duration: "0s", aligner: "ALIGN_MAX", critical: true},
		// Monitoring absence checks cannot exceed one day, so the 30-hour
		// deadline uses the host-published age since the last backup run.
		{slug: "backup_missed", metric: "age_seconds", label: "check", value: "backup_run", threshold: 108000, duration: "300s", aligner: "ALIGN_MAX"},
		{slug: "health_probe_failed", metric: "automation_last_exit", label: "unit", value: "ctrldb-health.service", threshold: 0, duration: "900s", aligner: "ALIGN_MAX"},
		{slug: "tls_expiring_60", metric: "tls_days_remaining", threshold: 60, duration: "3600s", aligner: "ALIGN_MIN", less: true},
		{slug: "tls_expiring_30", metric: "tls_days_remaining", threshold: 30, duration: "3600s", aligner: "ALIGN_MIN", less: true},
		{slug: "tls_expiring_14", metric: "tls_days_remaining", threshold: 14, duration: "3600s", aligner: "ALIGN_MIN", less: true, critical: true},
	}
}

// RenderProvisionedMonitoring binds explicit instance/channel inputs and the
// reviewed manifest. Unknown overrides are refused, never silently dropped or
// mapped to different checks. This does not enable any API or notification.
// Disposable environments render the same policies: their acceptance runs under
// the maintainer's identity (TESTING.md D-108), and teardown deletes the policies
// and channels apply recorded.
func RenderProvisionedMonitoring(c config.ProvisioningConfiguration, target MonitoringTarget, channels MonitoringChannels) (MonitoringPolicies, error) {
	fail := func() (MonitoringPolicies, error) {
		return MonitoringPolicies{}, errors.New("unsupported monitoring configuration or target")
	}
	if c.Revision() == "" || !monitoringNumericID.MatchString(target.ProjectNumber) || !monitoringNumericID.MatchString(target.InstanceID) {
		return fail()
	}
	if _, err := strconv.ParseUint(target.InstanceID, 10, 64); err != nil {
		return fail()
	}
	var w struct {
		Spec struct {
			Monitoring struct {
				Channels struct {
					Email  []string `json:"email"`
					Mobile string   `json:"mobileApp"`
				} `json:"channels"`
				Critical []string `json:"criticalOverride"`
			} `json:"monitoring"`
			Automations map[string]struct {
				Mode string `json:"mode"`
			} `json:"automations"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &w) != nil || w.Spec.Automations["AUTO-04"].Mode != "enforce" || w.Spec.Monitoring.Channels.Mobile != "google-cloud" || len(w.Spec.Monitoring.Channels.Email) == 0 || len(channels.Email) > 15 || len(channels.Email) != len(w.Spec.Monitoring.Channels.Email) {
		return fail()
	}
	// GCP permits at most 16 channels per policy; reserve one for critical mobile delivery.
	// https://docs.cloud.google.com/monitoring/quotas
	validChannel := func(name string) bool {
		for _, project := range []string{c.Project(), target.ProjectNumber} {
			prefix := "projects/" + project + "/notificationChannels/"
			if strings.HasPrefix(name, prefix) && monitoringNumericID.MatchString(strings.TrimPrefix(name, prefix)) {
				return true
			}
		}
		return false
	}
	// The Cloud Mobile app channel cannot be created by API. Without it,
	// critical alerts route to email only and the gap is recorded.
	if channels.Mobile != "" && !validChannel(channels.Mobile) {
		return fail()
	}
	// Project ID and number are aliases; compare channel IDs within this project.
	channelID := func(name string) string { return name[strings.LastIndex(name, "/")+1:] }
	used := map[string]bool{}
	if channels.Mobile != "" {
		used[channelID(channels.Mobile)] = true
	}
	emailNames := []string{}
	for _, email := range w.Spec.Monitoring.Channels.Email {
		name := channels.Email[email]
		if !validChannel(name) || used[channelID(name)] {
			return fail()
		}
		used[channelID(name)] = true
		emailNames = append(emailNames, name)
	}
	sort.Strings(emailNames)
	shapes := phaseOneAlerts()
	known := map[string]bool{}
	critical := map[string]bool{}
	for _, shape := range shapes {
		known[shape.slug] = true
		critical[shape.slug] = shape.critical
	}
	added := map[string]bool{}
	for _, slug := range w.Spec.Monitoring.Critical {
		if !known[slug] || added[slug] {
			return fail()
		}
		added[slug] = true
		critical[slug] = true
	}
	policies := make([]monitoringPolicy, 0, len(shapes))
	for _, shape := range shapes {
		names := append([]string(nil), emailNames...)
		if critical[shape.slug] && channels.Mobile != "" {
			names = append(names, channels.Mobile)
			sort.Strings(names)
		}
		body, err := renderMonitoringPolicy(c, target, shape, names)
		if err != nil {
			return fail()
		}
		policies = append(policies, monitoringPolicy{shape.slug, critical[shape.slug], body})
	}
	gaps := []string{}
	if channels.Mobile == "" {
		gaps = append(gaps, "critical mobile channel missing; critical alerts route to email only")
	}
	raw, err := json.Marshal(struct {
		Schema, ManifestSHA256, Project string
		Target                          MonitoringTarget
		Channels                        MonitoringChannels
		ProtectionGaps                  []string
		Policies                        []monitoringPolicy
	}{"HostMonitoringPoliciesV1", c.Revision(), c.Project(), target, channels, gaps, policies})
	if err != nil {
		return fail()
	}
	sum := sha256.Sum256(raw)
	return MonitoringPolicies{raw, hex.EncodeToString(sum[:])}, nil
}

// API shape: https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.alertPolicies
func renderMonitoringPolicy(c config.ProvisioningConfiguration, t MonitoringTarget, s alertShape, channels []string) ([]byte, error) {
	metric := s.metric
	if !strings.Contains(metric, ".googleapis.com/") {
		metric = "custom.googleapis.com/ctrldb/" + metric
	}
	quote := strconv.Quote
	filter := `resource.type="gce_instance" AND resource.labels.project_id=` + quote(c.Project()) + ` AND resource.labels.instance_id=` + quote(t.InstanceID) + ` AND resource.labels.zone=` + quote(c.Zone()) + ` AND metric.type=` + quote(metric)
	if s.label != "" {
		filter += ` AND metric.labels.` + s.label + `=` + quote(s.value)
	}
	if s.slug == "filesystem_full" {
		filter += ` AND metric.labels.mount=monitoring.regex.full_match("(root|data)")`
	}
	if s.slug == "vm_heartbeat" {
		filter = `resource.type="global" AND resource.labels.project_id=` + quote(c.Project()) + ` AND metric.type=` + quote(metric) + ` AND metric.labels.vm=` + quote(c.Instance()+":"+t.InstanceID)
	}
	condition := map[string]any{"filter": filter, "duration": s.duration, "trigger": map[string]int{"count": 1}}
	key := "conditionAbsent"
	if !s.absent {
		key = "conditionThreshold"
		comparison := "COMPARISON_GT"
		if s.less {
			comparison = "COMPARISON_LT"
		}
		condition["comparison"] = comparison
		condition["thresholdValue"] = s.threshold
		condition["aggregations"] = []map[string]string{{"alignmentPeriod": "60s", "perSeriesAligner": s.aligner}}
	}
	closeAfter := "1800s"
	if strings.HasPrefix(s.slug, "tls_expiring_") {
		closeAfter = "604800s"
	}
	return json.Marshal(map[string]any{
		"displayName": "MongoDB " + c.Environment() + " " + strings.ReplaceAll(s.slug, "_", " "),
		"userLabels":  map[string]string{"managed_by": "ctrldb", "environment": c.Environment(), "service": "mongodb", "check": s.slug},
		"enabled":     true, "combiner": "OR", "notificationChannels": channels,
		"conditions":    []map[string]any{{"displayName": s.slug, key: condition}},
		"alertStrategy": map[string]any{"autoClose": closeAfter, "notificationPrompts": []string{"OPENED", "CLOSED"}},
	})
}
