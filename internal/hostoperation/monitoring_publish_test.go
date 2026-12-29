// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func monitoringFixture(now time.Time) MonitoringObservation {
	clock := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
	return MonitoringObservation{
		Health:    DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true, ObservedAt: now, EffectiveTLSExpiresAt: now.Add(90*24*time.Hour + time.Hour)},
		Resources: bootIdentityFixture(), PITREnabled: true, PITRSpan: 10 * time.Minute,
		ActivatedAt: now.Add(-72 * time.Hour), BackupRunAt: now.Add(-20 * time.Hour), RunKnown: true,
		Usage:  &ResourceUsage{RootPercent: 41, DataPercent: 12.5, MemoryPercent: 63},
		Canary: &hostmongo.CanaryReceipt{ID: now.Format(time.RFC3339), At: now, ReadbackVerified: true},
		Protection: &hostmongo.ProtectionStatus{
			Newest:      &hostmongo.BackupSnapshot{Name: "2026-10-06T20:30:00Z", CompletedAt: now.Add(-2 * time.Hour)},
			PITREnd:     hostmongo.Timestamp{Seconds: clock.Seconds - 300, Increment: 1},
			ClusterTime: clock, ObservedAt: now,
		},
	}
}

func seriesValues(series []monitoringSeries) map[string]float64 {
	values := map[string]float64{}
	for _, s := range series {
		key := strings.TrimPrefix(s.Metric.Type, "custom.googleapis.com/ctrldb/")
		for _, label := range []string{"check", "unit", "mount"} {
			if v := s.Metric.Labels[label]; v != "" {
				key += "/" + v
			}
		}
		values[key] = s.Points[0].Value.DoubleValue
	}
	return values
}

func TestHealthSeriesReportsUnknownAsFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]struct {
		edit     func(*MonitoringObservation)
		want     map[string]float64
		absent   []string
		complete bool
	}{
		"healthy":                {func(*MonitoringObservation) {}, map[string]float64{"heartbeat": 1, "check_status/mongodb_primary": 1, "check_status/pbm_agent": 1, "check_status/pbm_storage": 1, "check_status/pitr_running": 1, "age_seconds/pitr_lag": 300, "age_seconds/backup": 7200, "age_seconds/backup_run": 72000, "filesystem_used_percent/root": 41, "filesystem_used_percent/data": 12.5, "memory_used_percent": 63, "tls_days_remaining": 90, "automation_heartbeat/ctrldb-health.service": 1, "automation_last_exit/ctrldb-health.service": 0}, nil, true},
		"primary down":           {func(o *MonitoringObservation) { o.Health.PrimaryAvailable = false }, map[string]float64{"check_status/mongodb_primary": 0}, nil, true},
		"protection unavailable": {func(o *MonitoringObservation) { o.Protection = nil }, map[string]float64{"check_status/pitr_running": 0, "automation_last_exit/ctrldb-health.service": 1}, []string{"age_seconds/pitr_lag", "age_seconds/backup"}, false},
		"no backup yet":          {func(o *MonitoringObservation) { o.Protection.Newest = nil }, map[string]float64{"check_status/pitr_running": 1}, []string{"age_seconds/backup"}, true},
		"pitr stalled":           {func(o *MonitoringObservation) { o.Protection.PITREnd.Seconds -= 3600 }, map[string]float64{"check_status/pitr_running": 0, "age_seconds/pitr_lag": 3900}, nil, true},
		"pitr disabled":          {func(o *MonitoringObservation) { o.PITREnabled = false }, map[string]float64{"check_status/pitr_running": 0}, nil, true},
		"no chunks":              {func(o *MonitoringObservation) { o.Protection.PITREnd = hostmongo.Timestamp{} }, map[string]float64{"check_status/pitr_running": 0}, []string{"age_seconds/pitr_lag"}, true},
		"storage drift":          {func(o *MonitoringObservation) { o.Health.PBMStorageConfigured = false }, map[string]float64{"check_status/pbm_storage": 0, "check_status/pitr_running": 0}, nil, true},
		"agent down":             {func(o *MonitoringObservation) { o.Health.PBMAgentAvailable = false }, map[string]float64{"check_status/pbm_agent": 0, "check_status/pitr_running": 0}, nil, true},
		"tls unknown":            {func(o *MonitoringObservation) { o.Health.EffectiveTLSExpiresAt = time.Time{} }, map[string]float64{}, []string{"tls_days_remaining"}, true},
		"no run yet":             {func(o *MonitoringObservation) { o.BackupRunAt = time.Time{} }, map[string]float64{"age_seconds/backup_run": 259200}, nil, true},
		"missed runs":            {func(o *MonitoringObservation) { o.BackupRunAt = now.Add(-31 * time.Hour) }, map[string]float64{"age_seconds/backup_run": 111600}, nil, true},
		"usage unknown":          {func(o *MonitoringObservation) { o.Usage = nil }, map[string]float64{"automation_last_exit/ctrldb-health.service": 1}, []string{"filesystem_used_percent/root", "filesystem_used_percent/data", "memory_used_percent"}, false},
		"canary unwritten":       {func(o *MonitoringObservation) { o.Canary = nil }, map[string]float64{"automation_last_exit/ctrldb-health.service": 1, "check_status/mongodb_primary": 1}, nil, false},
		"primary down no canary": {func(o *MonitoringObservation) { o.Health.PrimaryAvailable, o.Canary = false, nil }, map[string]float64{"check_status/mongodb_primary": 0, "automation_last_exit/ctrldb-health.service": 0}, nil, true},
		"run records unreadable": {func(o *MonitoringObservation) { o.RunKnown, o.BackupRunAt = false, time.Time{} }, map[string]float64{"automation_last_exit/ctrldb-health.service": 1}, []string{"age_seconds/backup_run"}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := monitoringFixture(now)
			c.edit(&o)
			series, complete := healthSeries(o, now)
			values := seriesValues(series)
			if complete != c.complete || len(series) != len(values) {
				t.Fatal("completion or duplicate series", complete, len(series), len(values))
			}
			for key, want := range c.want {
				if got, ok := values[key]; !ok || got != want {
					t.Fatal("series value", key, got, want)
				}
			}
			for _, key := range c.absent {
				if _, ok := values[key]; ok {
					t.Fatal("unknown age published as a value", key)
				}
			}
			for _, s := range series {
				if s.MetricKind != "GAUGE" || s.ValueType != "DOUBLE" || len(s.Points) != 1 || s.Points[0].Interval.EndTime != now.Format(time.RFC3339Nano) {
					t.Fatal("series shape", s.Metric.Type)
				}
				want := map[string]string{"project_id": "example-project", "instance_id": "1234567890123456789", "zone": "us-central1-a"}
				if s.Metric.Type == "custom.googleapis.com/ctrldb/heartbeat" {
					want = map[string]string{"project_id": "example-project"}
					if s.Resource.Type != "global" || s.Metric.Labels["vm"] != "example-node:1234567890123456789" {
						t.Fatal("heartbeat selector")
					}
				} else if s.Resource.Type != "gce_instance" {
					t.Fatal("resource type", s.Metric.Type)
				}
				if len(s.Resource.Labels) != len(want) {
					t.Fatal("resource labels", s.Resource.Labels)
				}
				for k, v := range want {
					if s.Resource.Labels[k] != v {
						t.Fatal("resource labels", s.Resource.Labels)
					}
				}
			}
		})
	}
}

func monitoringMetadata(t *testing.T, r BootResourceIdentity) *http.Client {
	client := metadataClient()
	client.Transport = escrowTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "169.254.169.254" || req.Header.Get("Metadata-Flavor") != "Google" || req.Header.Get("Authorization") != "" {
			t.Fatal("unsafe metadata request")
		}
		prefix := "/computeMetadata/v1/instance/service-accounts/" + r.ServiceAccount + "/"
		value := map[string]string{
			"/computeMetadata/v1/project/numeric-project-id": r.ProjectNumber,
			prefix + "email":  r.ServiceAccount,
			prefix + "scopes": "https://www.googleapis.com/auth/cloud-platform\n",
			prefix + "token":  `{"access_token":"synthetic-token-only-for-tests","expires_in":3600,"token_type":"Bearer"}`,
		}[req.URL.Path]
		if value == "" {
			t.Fatal("unexpected metadata path", req.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": []string{"Google"}}, Body: io.NopCloser(strings.NewReader(value))}, nil
	})
	return client
}

func TestHealthPublicationWritesOnceWithoutRetry(t *testing.T) {
	now := time.Now().UTC()
	for _, fault := range []string{"valid", "denied", "throttled", "server", "unexpected body", "lost", "foreign identity", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			o := monitoringFixture(now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			metadata := monitoringMetadata(t, o.Resources)
			if fault == "foreign identity" {
				o.Resources.Project = "Invalid_Project"
			}
			writes := 0
			api := escrowAPIClient()
			api.Transport = escrowTransport(func(req *http.Request) (*http.Response, error) {
				writes++
				if req.Method != "POST" || req.URL.String() != "https://monitoring.googleapis.com/v3/projects/example-project/timeSeries" || req.Header.Get("Authorization") != "Bearer synthetic-token-only-for-tests" || req.Header.Get("Content-Type") != "application/json" {
					t.Fatal("unexpected write", req.URL.String())
				}
				var body struct {
					TimeSeries []monitoringSeries `json:"timeSeries"`
				}
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || len(body.TimeSeries) != 14 {
					t.Fatal("write body", err, len(body.TimeSeries))
				}
				status, reply := 200, "{}\n"
				switch fault {
				case "denied":
					status, reply = 403, `{"error":{"code":403}}`
				case "throttled":
					status = 429
				case "server":
					status = 503
				case "unexpected body":
					reply = `{"unexpected":true}`
				case "lost":
					return nil, io.ErrUnexpectedEOF
				case "canceled":
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})
			got, err := publishObservation(ctx, metadata, api, o, now)
			switch fault {
			case "valid":
				if err != nil || writes != 1 || got.Series != 14 || !got.Complete || got.Schema != "HostHealthPublicationV1" {
					t.Fatal("valid publication refused", err, writes)
				}
			case "foreign identity":
				if err == nil || writes != 0 {
					t.Fatal("publication attempted without a usable token or identity", writes)
				}
			default:
				if err == nil || writes != 1 || got != (HealthPublication{}) {
					t.Fatal("failed publication reported or retried", writes)
				}
			}
		})
	}
}

func TestResourceUsageParsesMeminfoAndStatfs(t *testing.T) {
	meminfo := []byte("MemTotal:        8000000 kB\nMemFree:          100000 kB\nMemAvailable:    2000000 kB\n")
	if got, err := memoryUsedPercent(meminfo); err != nil || got != 75 {
		t.Fatal("memory", got, err)
	}
	for name, bad := range map[string]string{
		"missing available": "MemTotal: 8000000 kB\n",
		"zero total":        "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
		"available above":   "MemTotal: 10 kB\nMemAvailable: 11 kB\n",
		"duplicate":         "MemTotal: 10 kB\nMemTotal: 20 kB\nMemAvailable: 1 kB\n",
		"not a number":      "MemTotal: x kB\nMemAvailable: 1 kB\n",
	} {
		if _, err := memoryUsedPercent([]byte(bad)); err == nil {
			t.Fatal("malformed meminfo accepted", name)
		}
	}
	// Both mounts are read in turn, so other writes to the disk may move the
	// second reading slightly.
	dir := t.TempDir()
	usage, err := observeResourceUsage(dir, dir, func() ([]byte, error) { return meminfo, nil })
	if err != nil || usage.RootPercent < 0 || usage.RootPercent > 100 || math.Abs(usage.DataPercent-usage.RootPercent) > 1 || usage.MemoryPercent != 75 {
		t.Fatal("usage", usage, err)
	}
	if _, err := observeResourceUsage(dir+"/missing", dir, func() ([]byte, error) { return meminfo, nil }); err == nil {
		t.Fatal("missing mount accepted")
	}
}
