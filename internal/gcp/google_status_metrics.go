// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/runner"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// statusMetricNames are the host gauges in the order the program read them;
// the VM CPU utilization is read last.
var statusMetricNames = []string{"check_status", "age_seconds", "filesystem_used_percent", "memory_used_percent", "tls_days_remaining", "automation_last_exit", "automation_heartbeat", "backup_last_exit"}

var statusStamp = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$`)

// statusNanos is the program's timestamp: whole UTC seconds plus up to nine
// fractional digits, nothing else.
func statusNanos(value any) (int64, bool) {
	text, _ := value.(string)
	m := statusStamp.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	at, err := time.Parse("2006-01-02T15:04:05", m[1])
	if err != nil {
		return 0, false
	}
	fraction, _ := strconv.ParseInt((m[2] + "000000000")[:9], 10, 64)
	return at.Unix()*1e9 + fraction, true
}

// statusObservation reads one original VM and the newest bounded point of
// each health gauge, exactly as the legacy status program did, and returns
// the same closed DeploymentHealthMetricsV1 projection.
func (r *googleIdentityReader) statusObservation(ctx context.Context, t statusMetricsTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errDeploymentStatus }
	end, ok := statusNanos(t.At)
	if !t.valid() || !ok {
		return fail()
	}
	identity := googleIdentityTarget{t.Account, t.Project, t.ProjectNumber}
	vm, err := r.statusVM(ctx, identity, t)
	if err != nil {
		return fail()
	}
	result := map[string]any{"account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "instance": t.Instance, "instanceId": t.InstanceID, "zone": t.Zone, "at": t.At, "schema": "DeploymentHealthMetricsV1", "vm": vm, "points": []any{}}
	if vm["exists"] != true || vm["id"] != t.InstanceID || vm["name"] != t.Instance {
		return monitoringEncode(result)
	}
	newest := map[string]map[string]any{}
	parent := "projects/" + t.Project
	transport := &googleMonitoringReadHTTP{base: r.base, host: "monitoring.googleapis.com", path: "/v3/" + parent + "/timeSeries"}
	api, done, err := r.monitoringAPI(ctx, identity, transport)
	if err != nil {
		return fail()
	}
	defer done()
	metrics := []string{}
	for _, name := range statusMetricNames {
		metrics = append(metrics, hostoperation.MetricPrefix+name)
	}
	for _, metric := range append(metrics, statusCPUMetric) {
		hours := int64(1)
		if metric == hostoperation.MetricPrefix+"backup_last_exit" {
			hours = 36
		}
		start := end - hours*3600*1e9
		startText := time.Unix(start/1e9, 0).UTC().Format("2006-01-02T15:04:05Z")
		filter := `metric.type = "` + metric + `" AND resource.type = "gce_instance" AND resource.labels.project_id = "` + t.Project + `" AND resource.labels.instance_id = "` + t.InstanceID + `" AND resource.labels.zone = "` + t.Zone + `"`
		token, seen, complete := "", map[string]bool{}, false
		for range 4 {
			call := api.Projects.TimeSeries.List(parent).Filter(filter).IntervalStartTime(startText).IntervalEndTime(t.At).View("FULL").PageSize(1000)
			if token != "" {
				call = call.PageToken(token)
			}
			if _, err := call.Context(ctx).Do(); err != nil || transport.raw == nil {
				return fail()
			}
			var page map[string]any
			if monitoringJSON(transport.raw, &page) != nil || page == nil || statusProjectSeries(page, metric, t, newest, start, end) != nil {
				return fail()
			}
			next, present := page["nextPageToken"]
			text, isText := next.(string)
			if !present || next == nil || (isText && text == "") {
				complete = true
				break
			}
			if !isText || len(text) > 4096 || seen[text] {
				return fail()
			}
			seen[text], token = true, text
		}
		if !complete {
			return fail()
		}
	}
	again, err := r.statusVM(ctx, identity, t)
	if err != nil {
		return fail()
	}
	first, _ := json.Marshal(vm)
	second, _ := json.Marshal(again)
	if string(first) != string(second) {
		return fail()
	}
	keys := make([]string, 0, len(newest))
	for key := range newest {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	points := []any{}
	for _, key := range keys {
		points = append(points, newest[key])
	}
	result["points"] = points
	return monitoringEncode(result)
}

// statusVM is the program's VM record: absent on 404 only; the zone must be
// the target zone in one of the provider's link forms.
func (r *googleIdentityReader) statusVM(ctx context.Context, identity googleIdentityTarget, t statusMetricsTarget) (map[string]any, error) {
	transport := &googleMonitoringReadHTTP{base: r.base, host: "compute.googleapis.com", path: "/compute/v1/projects/" + t.Project + "/zones/" + t.Zone + "/instances/" + t.Instance}
	hc, logger, err := r.readGuardClient(ctx, identity, transport)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	api, err := compute.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com/compute/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errDeploymentStatus
	}
	_, err = api.Instances.Get(t.Project, t.Zone, t.Instance).Context(ctx).Do()
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == http.StatusNotFound {
		return map[string]any{"exists": false, "id": "", "name": "", "zone": "", "createdAt": "", "state": ""}, nil
	}
	var raw map[string]any
	if err != nil || transport.raw == nil || monitoringJSON(transport.raw, &raw) != nil || raw == nil {
		return nil, errDeploymentStatus
	}
	zone := "projects/" + t.Project + "/zones/" + t.Zone
	if !slices.Contains([]any{zone, "https://www.googleapis.com/compute/v1/" + zone, "https://compute.googleapis.com/compute/v1/" + zone}, raw["zone"]) {
		return nil, errDeploymentStatus
	}
	return map[string]any{"exists": true, "id": raw["id"], "name": raw["name"], "zone": t.Zone, "createdAt": raw["creationTimestamp"], "state": raw["status"]}, nil
}

func onlyKeys(value map[string]any, allowed ...string) bool {
	for key := range value {
		if !slices.Contains(allowed, key) {
			return false
		}
	}
	return true
}

// statusMetricLabelKey is the program's metric_key: string labels in the
// closed label sets only.
func statusMetricLabelKey(metric string, labels map[string]any) (string, bool) {
	strs := map[string]string{}
	for key, value := range labels {
		text, ok := value.(string)
		if !ok {
			return "", false
		}
		strs[key] = text
	}
	return statusMetricKey(metric, strs)
}

// statusProjectSeries is the program's project_series for one page.
func statusProjectSeries(page map[string]any, metric string, t statusMetricsTarget, newest map[string]map[string]any, start, end int64) error {
	invalid := errDeploymentStatus
	if !onlyKeys(page, "timeSeries", "nextPageToken", "executionErrors") {
		return invalid
	}
	if errs, ok := page["executionErrors"]; ok && errs != nil {
		if list, isList := errs.([]any); !isList || len(list) != 0 {
			return invalid
		}
	}
	var series []any
	if raw, ok := page["timeSeries"]; ok {
		if series, ok = raw.([]any); !ok {
			return invalid
		}
	}
	expectedResource := map[string]any{"type": "gce_instance", "labels": map[string]any{"project_id": t.Project, "instance_id": t.InstanceID, "zone": t.Zone}}
	expected, _ := json.Marshal(expectedResource)
	for _, value := range series {
		s, ok := value.(map[string]any)
		if !ok || s["metricKind"] != "GAUGE" || s["valueType"] != "DOUBLE" || !onlyKeys(s, "metric", "resource", "metricKind", "valueType", "points", "unit", "metadata") {
			return invalid
		}
		resource, _ := json.Marshal(s["resource"])
		if string(resource) != string(expected) {
			return invalid
		}
		definition := map[string]any{}
		if raw, present := s["metric"]; present {
			if definition, ok = raw.(map[string]any); !ok {
				return invalid
			}
		}
		if definition["type"] != metric || !onlyKeys(definition, "type", "labels") {
			return invalid
		}
		labels := map[string]any{}
		if raw, present := definition["labels"]; present {
			if labels, ok = raw.(map[string]any); !ok {
				return invalid
			}
		}
		key, ok := statusMetricLabelKey(metric, labels)
		if !ok || (metric == statusCPUMetric && labels["instance_name"] != t.Instance) {
			return invalid
		}
		var points []any
		if raw, present := s["points"]; present {
			if points, ok = raw.([]any); !ok {
				return invalid
			}
		}
		if len(points) > 1000 {
			return invalid
		}
		for _, value := range points {
			point, ok := value.(map[string]any)
			if !ok || len(point) != 2 {
				return invalid
			}
			interval, okInterval := point["interval"].(map[string]any)
			holder, okValue := point["value"].(map[string]any)
			if !okInterval || !okValue || !onlyKeys(interval, "startTime", "endTime") || len(holder) != 1 {
				return invalid
			}
			number, isNumber := holder["doubleValue"].(json.Number)
			when, okWhen := statusNanos(interval["endTime"])
			if !isNumber || !okWhen {
				return invalid
			}
			parsed, err := number.Float64()
			if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || when < start || when > end {
				return invalid
			}
			candidate := map[string]any{"metric": metric, "labels": labels, "observedAt": interval["endTime"], "value": number}
			if old := newest[key]; old != nil {
				oldWhen, _ := statusNanos(old["observedAt"])
				oldValue, _ := old["value"].(json.Number).Float64()
				if oldWhen == when && oldValue != parsed {
					return invalid
				}
				if oldWhen < when {
					newest[key] = candidate
				}
			} else {
				newest[key] = candidate
			}
			if len(newest) > 20 {
				return invalid
			}
		}
	}
	return nil
}

// readStatusObservation chooses the official client under explicit ADC and
// the legacy program otherwise; both return the same closed projection.
func (c *ReadClient) readStatusObservation(ctx context.Context, request runner.Request, runtime sdkRuntime, target statusMetricsTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.statusObservation(ctx, target)
	}
	out, err := c.boundary.runSDKDeploymentStatus(ctx, request, runtime, target)
	if err != nil || out.Stderr.String() != "" {
		return nil, errDeploymentStatus
	}
	return out.Stdout, nil
}
