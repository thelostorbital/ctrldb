// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func instanceInventoryPages(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		index := *calls
		*calls++
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.URL.Query().Get("fields") != googleInstanceInventoryProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Get("includeAllScopes") != "true" {
			t.Fatal("unbound instance inventory")
		}
		for key := range req.URL.Query() {
			if key != "fields" && key != "maxResults" && key != "pageToken" && key != "includeAllScopes" {
				t.Fatal("filtered instance inventory")
			}
		}
		if index >= len(pages) {
			t.Fatal("unexpected instance retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return inheritedRoleHTTPResponse(req, pages[index], status), nil
	})
	return calls
}

const instanceInventoryZone = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"

func instanceInventoryPage(items string, token string) string {
	suffix := ""
	if token != "" {
		suffix = `,"nextPageToken":"` + token + `"`
	}
	return `{"items":{"zones/us-central1-a":{"instances":[` + items + `]}}` + suffix + `}`
}
func instanceInventoryItem(id, name string) string {
	return `{"id":"` + id + `","name":"` + name + `","zone":"` + instanceInventoryZone + `"}`
}
func TestGoogleInstanceInventoryPaginationAndFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := instanceInventoryPages(t, r, []string{instanceInventoryPage(instanceInventoryItem("18446744073709551615", "first-instance"), "next"), instanceInventoryPage(instanceInventoryItem("7002", "second-instance"), ""), `{}`}, nil)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" {
			want := ""
			if *calls == 1 {
				want = "next"
			}
			if req.URL.Query().Get("pageToken") != want {
				t.Fatal("page token lost")
			}
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	got, err := c.readCompleteInstanceInventory(context.Background(), common)
	want, _ := json.MarshalIndent([]instanceAbsenceWire{{ID: "18446744073709551615", Name: "first-instance", Zone: instanceInventoryZone}, {ID: "7002", Name: "second-instance", Zone: instanceInventoryZone}}, "", "  ")
	want = append(want, '\n')
	if err != nil || !bytes.Equal(got, want) || *calls != 2 {
		t.Fatal("inventory changed", err)
	}
	got, err = c.readCompleteInstanceInventory(context.Background(), common)
	if err != nil || string(got) != "[]\n" || *calls != 3 {
		t.Fatal("inventory reused", err)
	}
}
func TestGoogleInstanceInventoryRejectsIncompleteEvidence(t *testing.T) {
	item := instanceInventoryItem("7001", "first-instance")
	for _, tc := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"SYNTHETIC_SECRET"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}}, {"quota", []string{`{}`}, []int{429}}, {"unavailable", []string{`{}`}, []int{503}},
		{"partial denied", []string{instanceInventoryPage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate id", []string{instanceInventoryPage(item, "next"), instanceInventoryPage(instanceInventoryItem("7001", "second-instance"), "")}, nil},
		{"duplicate name", []string{instanceInventoryPage(item, "next"), instanceInventoryPage(instanceInventoryItem("7002", "first-instance"), "")}, nil},
		{"partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"unreachable", []string{`{"unreachables":["us-central1-a"]}`}, nil},
		{"scope partial", []string{`{"items":{"zones/us-central1-a":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"contradictory", []string{strings.Replace(instanceInventoryPage(item, ""), `"instances":`, `"warning":{"code":"NO_RESULTS_ON_PAGE"},"instances":`, 1)}, nil},
		{"wrong scope", []string{strings.Replace(instanceInventoryPage(item, ""), `"zones/us-central1-a"`, `"zones/us-east1-b"`, 1)}, nil},
		{"wrong project", []string{instanceInventoryPage(strings.ReplaceAll(item, "example-project", "foreign-project"), "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil}, {"null scope", []string{`{"items":{"zones/us-central1-a":null}}`}, nil},
		{"null item", []string{instanceInventoryPage("null", "")}, nil}, {"null token", []string{`{"nextPageToken":null}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil}, {"duplicate", []string{`{"items":{},"items":{}}`}, nil},
		{"folded", []string{instanceInventoryPage(strings.Replace(item, `"id":"7001"`, `"id":"7001","ID":"7002"`, 1), "")}, nil},
		{"instances case", []string{strings.Replace(instanceInventoryPage(item, ""), `"instances"`, `"Instances"`, 1)}, nil},
		{"zone case", []string{instanceInventoryPage(strings.Replace(item, `"zone"`, `"Zone"`, 1), "")}, nil},
		{"name case", []string{instanceInventoryPage(strings.Replace(item, `"name"`, `"Name"`, 1), "")}, nil},
		{"warning case", []string{`{"items":{"zones/us-central1-a":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"token case", []string{`{"NextPageToken":"next"}`}, nil}, {"items case", []string{`{"Items":{}}`}, nil},
		{"missing id", []string{instanceInventoryPage(strings.Replace(item, `"id":"7001",`, "", 1), "")}, nil},
		{"numeric id", []string{instanceInventoryPage(strings.Replace(item, `"7001"`, `7001`, 1), "")}, nil},
		{"overflow", []string{instanceInventoryPage(instanceInventoryItem("18446744073709551616", "instance-one"), "")}, nil},
		{"regional instance", []string{`{"items":{"regions/us-central1":{"instances":[{"id":"7001","name":"regional-instance"}]}}}`}, nil},
		{"global resource", []string{`{"items":{"global":{"instances":[` + item + `]}}}`}, nil},
		{"global missing warning", []string{`{"items":{"global":{}}}`}, nil},
		{"AI zone record", []string{strings.ReplaceAll(instanceInventoryPage(item, ""), "us-central1-a", "us-central1-ai1a")}, nil},
		{"wrong location kind", []string{strings.ReplaceAll(instanceInventoryPage(item, ""), "/zones/", "/regions/")}, nil},
		{"zero id", []string{instanceInventoryPage(instanceInventoryItem("0", "instance-one"), "")}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := instanceInventoryPages(t, r, tc.pages, tc.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := r.instanceInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || *calls != len(tc.pages) {
				t.Fatal("unsafe evidence or retry", err, *calls)
			}
		})
	}
}

func TestGoogleInstanceInventoryInterrupted(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "cancel page"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := instanceInventoryPages(t, r, []string{`{}`}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
			}
			if mode == "cancel page" {
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if req.URL.Host == "compute.googleapis.com" {
						cancel()
					}
					return response, err
				})
			}
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			got, err := c.readCompleteInstanceInventory(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if err == nil || len(got) != 0 {
				t.Fatal("interrupted inventory accepted")
			}
			want := 0
			if mode == "cancel page" {
				want = 1
			}
			if *calls != want {
				t.Fatal("interrupted dispatch repeated")
			}
		})
	}
}

func TestGoogleInstanceInventoryDeadlineAndIdentity(t *testing.T) {
	for _, mode := range []string{"identity", "number", "deadline", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			user := identityUserFixture
			if mode == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: reader, commandTimeout: 100 * time.Millisecond, clock: runTestClock}
			target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if mode == "number" {
				target.projectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			start := time.Now()
			raw, err := c.readCompleteInstanceInventory(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop instance observation", err, calls)
			}
		})
	}
}

func TestGoogleInstanceInventoryHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleInstanceInventoryProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad instance HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, instanceInventoryPage(instanceInventoryItem("7001", "first-instance"), ""))
			}))
			defer server.Close()
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.instanceInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS network read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted instance evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("instance HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleInstanceInventoryCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/instances", "https://other.invalid/compute/v1/projects/example-project/aggregated/instances", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances/us-central1-a"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleInstanceInventoryHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe instance capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500&includeAllScopes=true", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe instance request accepted")
			}
		}
	}
	calls := 0
	transport := &googleInstanceInventoryHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances?maxResults=500&includeAllScopes=true", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded instance page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("instance aggregate byte bound reset")
	}
}

// This optional probe is read-only and emits no target identifiers or payloads.
func TestGoogleInstanceInventoryInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.account == "" || common.project == "" || common.projectNumber == "" {
		t.Fatal("explicit live identity required")
	}
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for range 2 {
		raw, err := c.readCompleteInstanceInventory(ctx, common)
		var items []instanceAbsenceWire
		if err != nil || decodeNetworkProviderJSON(raw, &items) != nil || items == nil {
			t.Fatal("official instance inventory compatibility failed")
		}
		t.Logf("verified complete instance inventory: %d rows", len(items))
	}
}

func TestGoogleInstanceInventoryEmptyScopesAndZonalNames(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := instanceInventoryPage(instanceInventoryItem("7001", "shared-name"), "next")
	second := strings.ReplaceAll(instanceInventoryPage(instanceInventoryItem("7002", "shared-name"), ""), "us-central1-a", "us-east1-b")
	calls := instanceInventoryPages(t, r, []string{`{"items":{"global":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"regions/us-central1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"one"}`, first, second}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := r.instanceInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
	var rows []instanceAbsenceWire
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 2 || *calls != 3 || rows[0].Zone == rows[1].Zone {
		t.Fatal("valid zonal inventory rejected", err)
	}
}
