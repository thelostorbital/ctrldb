// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

var errMonitoringPublish = errors.New("health publication incomplete; alerts will report the gap")

// Unit labels are the fixed values the reviewed alert policies select.
const (
	HealthUnitLabel = "ctrldb-health.service"
	BackupUnitLabel = "ctrldb-backup.service"
)

type monitoringResource struct {
	Type   string            `json:"type"`
	Labels map[string]string `json:"labels"`
}
type monitoringMetric struct {
	Type   string            `json:"type"`
	Labels map[string]string `json:"labels,omitempty"`
}
type monitoringPoint struct {
	Interval struct {
		EndTime string `json:"endTime"`
	} `json:"interval"`
	Value struct {
		DoubleValue float64 `json:"doubleValue"`
	} `json:"value"`
}
type monitoringSeries struct {
	Metric     monitoringMetric   `json:"metric"`
	Resource   monitoringResource `json:"resource"`
	MetricKind string             `json:"metricKind"`
	ValueType  string             `json:"valueType"`
	Points     []monitoringPoint  `json:"points"`
}

// HealthPublication is the public result of one run. It contains only metric
// names, labels and values, never credentials or provider diagnostics.
type HealthPublication struct {
	Schema      string    `json:"schema"`
	Series      int       `json:"series"`
	Complete    bool      `json:"complete"`
	PublishedAt time.Time `json:"publishedAt"`
}

func newSeries(r BootResourceIdentity, metric string, labels map[string]string, value float64, at time.Time) monitoringSeries {
	s := monitoringSeries{Metric: monitoringMetric{Type: "custom.googleapis.com/ctrldb/" + metric, Labels: labels}, MetricKind: "GAUGE", ValueType: "DOUBLE",
		Resource: monitoringResource{Type: "gce_instance", Labels: map[string]string{"project_id": r.Project, "instance_id": r.InstanceID, "zone": r.Zone}}}
	var p monitoringPoint
	p.Interval.EndTime = at.UTC().Format(time.RFC3339Nano)
	p.Value.DoubleValue = value
	s.Points = []monitoringPoint{p}
	return s
}

func indicator(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

// healthSeries derives the fixed low-cardinality health set. Unknown values are
// published as failures, and an unavailable age is omitted rather than shown
// as fresh; the corresponding status series carries the failure.
func healthSeries(o MonitoringObservation, now time.Time) ([]monitoringSeries, bool) {
	r, h := o.Resources, o.Health
	check := func(name string, ok bool) monitoringSeries {
		return newSeries(r, "check_status", map[string]string{"check": name}, indicator(ok), now)
	}
	heartbeat := newSeries(r, "heartbeat", map[string]string{"vm": r.InstanceName + ":" + r.InstanceID}, 1, now)
	heartbeat.Resource = monitoringResource{Type: "global", Labels: map[string]string{"project_id": r.Project}}
	storage := h.PBMStorageReachable && h.PBMStorageConfigured
	series := []monitoringSeries{heartbeat, check("mongodb_primary", h.PrimaryAvailable), check("pbm_agent", h.PBMAgentAvailable), check("pbm_storage", storage)}
	p := o.Protection
	pitr := false
	if p != nil {
		clock := time.Unix(int64(p.ClusterTime.Seconds), 0).UTC()
		if p.PITREnd.Seconds != 0 {
			lag := clock.Sub(time.Unix(int64(p.PITREnd.Seconds), 0)).Seconds()
			// PBM uploads a slice per span; allow one span plus upload slack.
			pitr = o.PITREnabled && storage && h.PBMAgentAvailable && lag >= 0 && lag <= (o.PITRSpan+5*time.Minute).Seconds()
			series = append(series, newSeries(r, "age_seconds", map[string]string{"check": "pitr_lag"}, math.Max(lag, 0), now))
		}
		if p.Newest != nil {
			series = append(series, newSeries(r, "age_seconds", map[string]string{"check": "backup"}, math.Max(now.Sub(p.Newest.CompletedAt).Seconds(), 0), now))
		}
	}
	series = append(series, check("pitr_running", pitr))
	// The missed-backup deadline exceeds Monitoring's one-day absence limit, so
	// the age since the last run (or activation, before the first) is published.
	if o.RunKnown && !o.ActivatedAt.IsZero() {
		since := o.ActivatedAt
		if o.BackupRunAt.After(since) {
			since = o.BackupRunAt
		}
		series = append(series, newSeries(r, "age_seconds", map[string]string{"check": "backup_run"}, math.Max(now.Sub(since).Seconds(), 0), now))
	}
	if !h.EffectiveTLSExpiresAt.IsZero() {
		series = append(series, newSeries(r, "tls_days_remaining", nil, math.Floor(h.EffectiveTLSExpiresAt.Sub(now).Hours()/24), now))
	}
	if u := o.Usage; u != nil {
		series = append(series,
			newSeries(r, "filesystem_used_percent", map[string]string{"mount": "root"}, u.RootPercent, now),
			newSeries(r, "filesystem_used_percent", map[string]string{"mount": "data"}, u.DataPercent, now),
			newSeries(r, "memory_used_percent", nil, u.MemoryPercent, now))
	}
	// A responding primary must also have accepted this run's synthetic canary,
	// the data an isolated restore later verifies.
	complete := p != nil && o.RunKnown && o.Usage != nil && (o.Canary != nil || !h.PrimaryAvailable)
	series = append(series,
		newSeries(r, "automation_heartbeat", map[string]string{"unit": HealthUnitLabel}, 1, now),
		newSeries(r, "automation_last_exit", map[string]string{"unit": HealthUnitLabel}, 1-indicator(complete), now))
	return series, complete
}

// writeSeries performs exactly one timeSeries.create to Google's fixed TLS
// endpoint. It never retries: a lost or partial write is visible as a stale or
// absent series, which the reviewed absence policies alert on.
func writeSeries(ctx context.Context, client *http.Client, token escrowToken, project string, series []monitoringSeries) error {
	if ctx == nil || ctx.Err() != nil || client == nil || !projectPattern.MatchString(project) || len(series) == 0 || len(series) > 200 || time.Now().UTC().Add(30*time.Second).After(token.expires) {
		return errMonitoringPublish
	}
	body, err := json.Marshal(struct {
		TimeSeries []monitoringSeries `json:"timeSeries"`
	}{series})
	if err != nil || len(body) > 1<<20 {
		return errMonitoringPublish
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://monitoring.googleapis.com/v3/projects/"+project+"/timeSeries", bytes.NewReader(body))
	if err != nil {
		return errMonitoringPublish
	}
	req.Header.Set("Authorization", "Bearer "+token.value)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errMonitoringPublish
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > 4096 || strings.TrimSpace(string(raw)) != "{}" {
		return errMonitoringPublish
	}
	return nil
}

// PublishEnrolledHealth observes the enrolled stack, writes one synthetic
// canary document into the CtrlDB-owned canary namespace, and writes one fixed
// set of health series as the grant's original VM service account. It grants
// no repair, restart or backup authority.
func PublishEnrolledHealth(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (HealthPublication, error) {
	if ctx == nil || ctx.Err() != nil {
		return HealthPublication{}, errMonitoringPublish
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	observation, err := inspectEnrolledDatabase(ctx, root, releaseKey, version, pin, true, true)
	if err != nil {
		return HealthPublication{}, errMonitoringPublish
	}
	proof, _, activation, err := loadActivatedBoot(root, pin, time.Now().UTC())
	if err != nil || currentBootAuthorized(root, activation, proof) != nil || !noMaintenanceFence(root, proof.SHA256()) {
		return HealthPublication{}, errMonitoringPublish
	}
	metadata := metadataClient()
	defer metadata.CloseIdleConnections()
	return publishObservation(ctx, metadata, escrowAPIClient(), observation, time.Now().UTC())
}

// The token is read from the link-local metadata server for the grant's exact
// attached service account; only the write goes to the API endpoint.
func publishObservation(ctx context.Context, metadata, api *http.Client, o MonitoringObservation, now time.Time) (HealthPublication, error) {
	r := o.Resources
	if !r.valid() {
		return HealthPublication{}, errMonitoringPublish
	}
	token, err := readEscrowToken(ctx, metadata, r.ServiceAccount, r.ProjectNumber)
	if err != nil {
		return HealthPublication{}, errMonitoringPublish
	}
	series, complete := healthSeries(o, now)
	if err := writeSeries(ctx, api, token, r.Project, series); err != nil {
		return HealthPublication{}, err
	}
	return HealthPublication{Schema: "HostHealthPublicationV1", Series: len(series), Complete: complete, PublishedAt: now}, nil
}
