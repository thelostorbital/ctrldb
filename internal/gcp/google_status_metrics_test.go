// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type statusReply struct {
	status int
	body   any
}

var statusTestTarget = statusMetricsTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Instance: "example-vm", InstanceID: "987654321", Zone: "us-central1-a", At: "2026-10-14T12:00:00Z"}

var statusTestVM = map[string]any{"id": "987654321", "name": "example-vm", "zone": "projects/example-project/zones/us-central1-a", "creationTimestamp": "2026-10-13T12:00:00Z", "status": "RUNNING"}

func statusSeries(metric string, labels map[string]any, value any) map[string]any {
	return map[string]any{"metric": map[string]any{"type": metric, "labels": labels}, "resource": map[string]any{"type": "gce_instance", "labels": map[string]any{"project_id": "example-project", "instance_id": "987654321", "zone": "us-central1-a"}}, "metricKind": "GAUGE", "valueType": "DOUBLE", "points": []any{map[string]any{"interval": map[string]any{"endTime": "2026-10-14T11:59:00Z"}, "value": map[string]any{"doubleValue": value}}}}
}

// statusReaderFixture replies to Compute and Monitoring reads in order; every
// identity request goes to the identity fixture.
func statusReaderFixture(t *testing.T, replies []statusReply) (*googleIdentityReader, *[]*url.URL, *[]statusReply) {
	t.Helper()
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls, pending := reader.base, []*url.URL{}, append([]statusReply(nil), replies...)
	reader.base = identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "compute.googleapis.com" && r.URL.Host != "monitoring.googleapis.com" {
			return base.RoundTrip(r)
		}
		if r.Method != http.MethodGet || len(pending) == 0 {
			t.Fatal("unexpected status request", r.Method, r.URL)
		}
		calls = append(calls, r.URL)
		reply := pending[0]
		pending = pending[1:]
		raw, _ := json.Marshal(reply.body)
		return &http.Response{StatusCode: reply.status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: r}, nil
	})
	return reader, &calls, &pending
}

func TestGoogleStatusObservationReadsVMAndNewestPoints(t *testing.T) {
	first := map[string]any{"timeSeries": []any{statusSeries(hostoperation.MetricPrefix+"check_status", map[string]any{"check": "mongodb_primary"}, 0)}, "nextPageToken": "next"}
	cpu := map[string]any{"timeSeries": []any{statusSeries(statusCPUMetric, map[string]any{"instance_name": "example-vm"}, 1.2)}}
	replies := []statusReply{{200, statusTestVM}, {200, first}, {200, map[string]any{}}}
	for range 7 {
		replies = append(replies, statusReply{200, map[string]any{}})
	}
	replies = append(replies, statusReply{200, cpu}, statusReply{200, statusTestVM})
	reader, calls, pending := statusReaderFixture(t, replies)
	raw, err := reader.statusObservation(context.Background(), statusTestTarget)
	if err != nil || len(*pending) != 0 {
		t.Fatal(err, len(*pending))
	}
	got, err := parseStatusMetrics(raw, statusTestTarget)
	if err != nil || len(got.Points) != 2 || got.Points[0].Metric != statusCPUMetric || *got.Points[0].Value != 1.2 || *got.Points[1].Value != 0 || !got.VM.Exists || got.VM.State != "RUNNING" {
		t.Fatalf("observation %s %v", raw, err)
	}
	query := (*calls)[1].Query()
	if !strings.Contains(query.Get("filter"), `resource.labels.instance_id = "987654321"`) || query.Get("view") != "FULL" || query.Get("pageSize") != "1000" || query.Get("interval.startTime") != "2026-10-14T11:00:00Z" || query.Get("interval.endTime") != statusTestTarget.At || query.Has("pageToken") {
		t.Fatal("series listing changed", (*calls)[1])
	}
	if (*calls)[2].Query().Get("pageToken") != "next" {
		t.Fatal("pagination changed")
	}
	if backup := (*calls)[9].Query(); !strings.Contains(backup.Get("filter"), "backup_last_exit") || backup.Get("interval.startTime") != "2026-10-13T00:00:00Z" {
		t.Fatal("backup window changed", (*calls)[9])
	}
	if (*calls)[0].Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/example-vm" {
		t.Fatal("VM read changed", (*calls)[0])
	}
}

func TestGoogleStatusObservationSkipsMetricsForAbsentOrReplacedVM(t *testing.T) {
	replaced := map[string]any{}
	for k, v := range statusTestVM {
		replaced[k] = v
	}
	replaced["id"] = "987654322"
	for name, reply := range map[string]statusReply{"absent": {404, map[string]any{"error": map[string]any{"code": 404}}}, "replaced": {200, replaced}} {
		t.Run(name, func(t *testing.T) {
			reader, calls, _ := statusReaderFixture(t, []statusReply{reply})
			raw, err := reader.statusObservation(context.Background(), statusTestTarget)
			got, parseErr := parseStatusMetrics(raw, statusTestTarget)
			if err != nil || parseErr != nil || len(got.Points) != 0 || len(*calls) != 1 || got.VM.Exists != (name == "replaced") {
				t.Fatalf("%s %v %v", raw, err, parseErr)
			}
		})
	}
}

func TestGoogleStatusObservationRefusesErrorsDriftAndForeignSeries(t *testing.T) {
	empty := make([]statusReply, 9)
	for i := range empty {
		empty[i] = statusReply{200, map[string]any{}}
	}
	stopping := map[string]any{}
	for k, v := range statusTestVM {
		stopping[k] = v
	}
	stopping["status"] = "STOPPING"
	good := statusSeries(statusCPUMetric, map[string]any{"instance_name": "example-vm"}, 0)
	foreignResource := statusSeries(statusCPUMetric, map[string]any{"instance_name": "example-vm"}, 0)
	foreignResource["resource"].(map[string]any)["labels"].(map[string]any)["instance_id"] = "111"
	foreignName := statusSeries(statusCPUMetric, map[string]any{"instance_name": "other-vm"}, 0)
	missingValue := statusSeries(statusCPUMetric, map[string]any{"instance_name": "example-vm"}, 0)
	missingValue["points"].([]any)[0].(map[string]any)["value"] = map[string]any{}
	conflict := statusSeries(statusCPUMetric, map[string]any{"instance_name": "example-vm"}, 1)
	withCPU := func(page map[string]any) []statusReply {
		return append(append([]statusReply{{200, statusTestVM}}, empty[:8]...), statusReply{200, page})
	}
	cases := map[string][]statusReply{
		"denied VM":         {{403, map[string]any{"error": map[string]any{"code": 403}}}},
		"series error":      {{200, statusTestVM}, {503, map[string]any{"error": map[string]any{"code": 503}}}},
		"VM drift":          append(append([]statusReply{{200, statusTestVM}}, empty...), statusReply{200, stopping}),
		"repeated token":    {{200, statusTestVM}, {200, map[string]any{"nextPageToken": "t"}}, {200, map[string]any{"nextPageToken": "t"}}},
		"foreign resource":  withCPU(map[string]any{"timeSeries": []any{foreignResource}}),
		"foreign CPU name":  withCPU(map[string]any{"timeSeries": []any{foreignName}}),
		"missing value":     withCPU(map[string]any{"timeSeries": []any{missingValue}}),
		"conflicting point": withCPU(map[string]any{"timeSeries": []any{good, conflict}}),
		"partial response":  withCPU(map[string]any{"executionErrors": []any{map[string]any{"code": 4}}}),
		"unknown key":       withCPU(map[string]any{"unit": "1"}),
	}
	for name, replies := range cases {
		t.Run(name, func(t *testing.T) {
			reader, _, pending := statusReaderFixture(t, replies)
			if raw, err := reader.statusObservation(context.Background(), statusTestTarget); err == nil || len(*pending) != 0 {
				t.Fatalf("accepted %s (pending %d)", raw, len(*pending))
			}
		})
	}
	invalid := statusTestTarget
	invalid.Instance = `bad" OR "1`
	reader, calls, _ := statusReaderFixture(t, nil)
	if _, err := reader.statusObservation(context.Background(), invalid); err == nil || len(*calls) != 0 {
		t.Fatal("invalid target read")
	}
}
