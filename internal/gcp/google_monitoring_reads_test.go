// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// monitoringReaderFixture serves Monitoring pages by collection; every other
// request goes to the identity fixture.
func monitoringReaderFixture(t *testing.T, pages map[string][]string, check func(*http.Request)) (*googleIdentityReader, map[string]int) {
	t.Helper()
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := reader.base, map[string]int{}
	reader.base = identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "monitoring.googleapis.com" {
			return base.RoundTrip(r)
		}
		if r.Method != http.MethodGet || r.Header.Get("X-Goog-User-Project") != "example-project" || r.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("monitoring read capability or credentials changed")
		}
		collection := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if check != nil {
			check(r)
		}
		list := pages[collection]
		if calls[collection] >= len(list) {
			t.Fatal("unexpected monitoring page", collection)
		}
		body := list[calls[collection]]
		calls[collection]++
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	return reader, calls
}

func TestGoogleMonitoringChannelsProjectExactly(t *testing.T) {
	target := monitoringChannelsTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	pages := map[string][]string{"notificationChannels": {
		`{"notificationChannels":[{"name":"projects/123456789/notificationChannels/20","type":"email","enabled":true,"verificationStatus":"VERIFIED","labels":{"email_address":"ops@example.com"},"description":"dropped","userLabels":{"x":"y"}}],"nextPageToken":"t1","totalSize":2}`,
		`{"notificationChannels":[{"name":"projects/example-project/notificationChannels/100","type":"slack","enabled":false,"labels":{"channel_name":"#ops"}}]}`,
	}}
	reader, calls := monitoringReaderFixture(t, pages, func(r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/v3/projects/example-project/notificationChannels" || q.Get("pageSize") != "100" || (q.Has("pageToken") && q.Get("pageToken") != "t1") {
			t.Fatal("channel listing changed", r.URL.String())
		}
	})
	raw, err := reader.monitoringChannels(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	// Sorted by the identity string, as the program sorted it; unsupported
	// fields and non-email labels are never emitted.
	want := `{"account":"operator@example.com","channels":[{"enabled":false,"name":"projects/example-project/notificationChannels/100","type":"slack"},{"enabled":true,"labels":{"email_address":"ops@example.com"},"name":"projects/123456789/notificationChannels/20","type":"email","verificationStatus":"VERIFIED"}],"project":"example-project","projectNumber":"123456789","schema":"MonitoringChannelsV1"}`
	if string(raw) != want || calls["notificationChannels"] != 2 {
		t.Fatalf("channels %s", raw)
	}
	if _, err := parseMonitoringChannels(raw, target); err != nil {
		t.Fatal("projection not accepted by the closed parser", err)
	}
	for name, page := range map[string]string{
		"foreign project":  `{"notificationChannels":[{"name":"projects/other/notificationChannels/1","type":"slack"}]}`,
		"non-canonical id": `{"notificationChannels":[{"name":"projects/example-project/notificationChannels/012","type":"slack"}]}`,
		"duplicate id":     `{"notificationChannels":[{"name":"projects/example-project/notificationChannels/1"},{"name":"projects/123456789/notificationChannels/1"}]}`,
		"unknown key":      `{"notificationChannels":[],"unreachable":[]}`,
		"email labels":     `{"notificationChannels":[{"name":"projects/example-project/notificationChannels/1","type":"email","labels":{"email_address":"a@example.com","extra":"x"}}]}`,
		"null list":        `{"notificationChannels":null}`,
		"repeated token":   `{"nextPageToken":"t"}`,
	} {
		t.Run(name, func(t *testing.T) {
			list := []string{page}
			if name == "repeated token" {
				list = []string{page, page}
			}
			reader, _ := monitoringReaderFixture(t, map[string][]string{"notificationChannels": list}, nil)
			if raw, err := reader.monitoringChannels(context.Background(), target); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}

func TestGoogleMonitoringPoliciesProjectExactly(t *testing.T) {
	target := monitoringPoliciesTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Environment: "staging"}
	pages := map[string][]string{"alertPolicies": {
		`{"alertPolicies":[{"name":"projects/example-project/alertPolicies/9","displayName":"b","enabled":true,"combiner":"OR","conditions":[{"displayName":"c","conditionThreshold":{"thresholdValue":0.9,"duration":"300s"}}],"userLabels":{"managed_by":"ctrldb"},"creationRecord":{"mutateTime":"x"}},{"name":"projects/123456789/alertPolicies/10","displayName":"a"}],"totalSize":2}`,
	}}
	reader, _ := monitoringReaderFixture(t, pages, func(r *http.Request) {
		if r.URL.Query().Get("filter") != `user_labels.managed_by = "ctrldb" AND user_labels.environment = "staging"` || r.URL.Query().Get("pageSize") != "100" {
			t.Fatal("policy listing changed", r.URL.String())
		}
	})
	raw, err := reader.monitoringPolicies(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"account":"operator@example.com","environment":"staging","policies":[{"displayName":"a","name":"projects/123456789/alertPolicies/10"},{"combiner":"OR","conditions":[{"conditionThreshold":{"duration":"300s","thresholdValue":0.9},"displayName":"c"}],"displayName":"b","enabled":true,"name":"projects/example-project/alertPolicies/9","userLabels":{"managed_by":"ctrldb"}}],"project":"example-project","projectNumber":"123456789","schema":"MonitoringPoliciesV1"}`
	if string(raw) != want {
		t.Fatalf("policies %s", raw)
	}
	reader, _ = monitoringReaderFixture(t, map[string][]string{"alertPolicies": {`{"alertPolicies":[{"name":"projects/other/alertPolicies/1"}]}`}}, nil)
	if _, err := reader.monitoringPolicies(context.Background(), target); err == nil {
		t.Fatal("foreign policy accepted")
	}
}

func TestGoogleMonitoringPublishedReadsHeartbeatOnlyWhenPublished(t *testing.T) {
	target := monitoringPublishedTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", VM: "ctrldb-staging:42"}
	now := time.Date(2026, 11, 29, 10, 30, 15, 500, time.UTC)
	descriptors := `{"metricDescriptors":[{"name":"projects/123456789/metricDescriptors/custom.googleapis.com/ctrldb/heartbeat","type":"custom.googleapis.com/ctrldb/heartbeat","metricKind":"GAUGE","valueType":"DOUBLE","labels":[{"key":"vm"},{"key":"environment","valueType":"STRING"}],"displayName":"dropped"}]}`
	pages := map[string][]string{
		"metricDescriptors": {descriptors},
		"timeSeries":        {`{"timeSeries":[{"points":[{"interval":{"endTime":"2026-11-29T10:20:00Z"}},{"interval":{"endTime":"2026-11-29T10:25:00Z"}}]}]}`},
	}
	reader, calls := monitoringReaderFixture(t, pages, func(r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "/metricDescriptors"):
			if q.Get("filter") != `metric.type = starts_with("custom.googleapis.com/ctrldb/")` || q.Get("pageSize") != "100" {
				t.Fatal("descriptor listing changed", r.URL.String())
			}
		default:
			if q.Get("filter") != `metric.type = "custom.googleapis.com/ctrldb/heartbeat" AND metric.labels.vm = "ctrldb-staging:42"` || q.Get("interval.startTime") != "2026-11-29T10:10:15Z" || q.Get("interval.endTime") != "2026-11-29T10:30:15Z" || q.Get("view") != "FULL" || q.Get("pageSize") != "10" {
				t.Fatal("heartbeat listing changed", r.URL.String())
			}
		}
	})
	raw, err := reader.monitoringPublished(context.Background(), target, now)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"account":"operator@example.com","descriptors":[{"labels":[{"key":"environment","valueType":"STRING"},{"key":"vm","valueType":"STRING"}],"metricKind":"GAUGE","type":"custom.googleapis.com/ctrldb/heartbeat","valueType":"DOUBLE"}],"heartbeat":"2026-11-29T10:25:00Z","project":"example-project","projectNumber":"123456789","schema":"MonitoringPublishedV1","vm":"ctrldb-staging:42"}`
	if string(raw) != want || calls["timeSeries"] != 1 {
		t.Fatalf("published %s", raw)
	}
	if seen, err := parseMonitoringPublished(raw, target); err != nil || !seen.heartbeat.Equal(time.Date(2026, 11, 29, 10, 25, 0, 0, time.UTC)) {
		t.Fatal("projection not accepted by the closed parser", err)
	}
	// Without the heartbeat gauge no series is read and the heartbeat is null.
	reader, calls = monitoringReaderFixture(t, map[string][]string{"metricDescriptors": {`{}`}}, nil)
	if raw, err := reader.monitoringPublished(context.Background(), target, now); err != nil || !strings.Contains(string(raw), `"descriptors":[],"heartbeat":null`) || calls["timeSeries"] != 0 {
		t.Fatalf("unpublished %s %v", raw, err)
	}
	for name, list := range map[string]map[string][]string{
		"two series":        {"metricDescriptors": {descriptors}, "timeSeries": {`{"timeSeries":[{},{}]}`}},
		"series pagination": {"metricDescriptors": {descriptors}, "timeSeries": {`{"timeSeries":[],"nextPageToken":"x"}`}},
		"foreign gauge":     {"metricDescriptors": {strings.ReplaceAll(descriptors, "projects/123456789/", "projects/other/")}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _ := monitoringReaderFixture(t, list, nil)
			if raw, err := reader.monitoringPublished(context.Background(), target, now); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}
