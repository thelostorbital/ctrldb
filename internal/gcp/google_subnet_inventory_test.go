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

func subnetInventoryPages(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		index := *calls
		*calls++
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/subnetworks" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.URL.Query().Get("fields") != googleSubnetInventoryProjection || req.URL.Query().Get("maxResults") != "500" {
			t.Fatal("unbound subnet inventory")
		}
		for key := range req.URL.Query() {
			if key != "fields" && key != "maxResults" && key != "pageToken" {
				t.Fatal("filtered subnet inventory")
			}
		}
		if index >= len(pages) {
			t.Fatal("unexpected network retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return inheritedRoleHTTPResponse(req, pages[index], status), nil
	})
	return calls
}

const subnetInventoryRegion = "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"

func subnetInventoryPage(items string, token string) string {
	suffix := ""
	if token != "" {
		suffix = `,"nextPageToken":"` + token + `"`
	}
	return `{"items":{"regions/us-central1":{"subnetworks":[` + items + `]}}` + suffix + `}`
}
func subnetInventoryItem(id, name string) string {
	return `{"id":"` + id + `","name":"` + name + `","region":"` + subnetInventoryRegion + `"}`
}
func TestGoogleSubnetInventoryPaginationAndFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := subnetInventoryPages(t, r, []string{subnetInventoryPage(subnetInventoryItem("18446744073709551615", "first-subnet"), "next"), subnetInventoryPage(subnetInventoryItem("7002", "second-subnet"), ""), `{}`}, nil)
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
	got, err := c.readCompleteSubnetInventory(context.Background(), common)
	want, _ := json.MarshalIndent([]subnetAbsenceWire{{ID: "18446744073709551615", Name: "first-subnet", Region: subnetInventoryRegion}, {ID: "7002", Name: "second-subnet", Region: subnetInventoryRegion}}, "", "  ")
	want = append(want, '\n')
	if err != nil || !bytes.Equal(got, want) || *calls != 2 {
		t.Fatal("inventory changed", err)
	}
	got, err = c.readCompleteSubnetInventory(context.Background(), common)
	if err != nil || string(got) != "[]\n" || *calls != 3 {
		t.Fatal("inventory reused", err)
	}
}
func TestGoogleSubnetInventoryRejectsIncompleteEvidence(t *testing.T) {
	item := subnetInventoryItem("7001", "first-subnet")
	for _, tc := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"SYNTHETIC_SECRET"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}}, {"quota", []string{`{}`}, []int{429}}, {"unavailable", []string{`{}`}, []int{503}},
		{"partial denied", []string{subnetInventoryPage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate id", []string{subnetInventoryPage(item, "next"), subnetInventoryPage(subnetInventoryItem("7001", "second-subnet"), "")}, nil},
		{"duplicate name", []string{subnetInventoryPage(item, "next"), subnetInventoryPage(subnetInventoryItem("7002", "first-subnet"), "")}, nil},
		{"partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"unreachable", []string{`{"unreachables":["us-central1"]}`}, nil},
		{"scope partial", []string{`{"items":{"regions/us-central1":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"contradictory", []string{strings.Replace(subnetInventoryPage(item, ""), `"subnetworks":`, `"warning":{"code":"NO_RESULTS_ON_PAGE"},"subnetworks":`, 1)}, nil},
		{"wrong scope", []string{strings.Replace(subnetInventoryPage(item, ""), `"regions/us-central1"`, `"regions/us-east1"`, 1)}, nil},
		{"wrong project", []string{subnetInventoryPage(strings.ReplaceAll(item, "example-project", "foreign-project"), "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil}, {"null scope", []string{`{"items":{"regions/us-central1":null}}`}, nil},
		{"null item", []string{subnetInventoryPage("null", "")}, nil}, {"null token", []string{`{"nextPageToken":null}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil}, {"duplicate", []string{`{"items":{},"items":{}}`}, nil},
		{"folded", []string{subnetInventoryPage(strings.Replace(item, `"id":"7001"`, `"id":"7001","ID":"7002"`, 1), "")}, nil},
		{"subnetworks case", []string{strings.Replace(subnetInventoryPage(item, ""), `"subnetworks"`, `"Subnetworks"`, 1)}, nil},
		{"region case", []string{subnetInventoryPage(strings.Replace(item, `"region"`, `"Region"`, 1), "")}, nil},
		{"name case", []string{subnetInventoryPage(strings.Replace(item, `"name"`, `"Name"`, 1), "")}, nil},
		{"warning case", []string{`{"items":{"regions/us-central1":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"token case", []string{`{"NextPageToken":"next"}`}, nil}, {"items case", []string{`{"Items":{}}`}, nil},
		{"missing id", []string{subnetInventoryPage(strings.Replace(item, `"id":"7001",`, "", 1), "")}, nil},
		{"numeric id", []string{subnetInventoryPage(strings.Replace(item, `"7001"`, `7001`, 1), "")}, nil},
		{"overflow", []string{subnetInventoryPage(subnetInventoryItem("18446744073709551616", "subnet-one"), "")}, nil},
		{"zero id", []string{subnetInventoryPage(subnetInventoryItem("0", "subnet-one"), "")}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := subnetInventoryPages(t, r, tc.pages, tc.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := r.subnetInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || *calls != len(tc.pages) {
				t.Fatal("unsafe evidence or retry", err, *calls)
			}
		})
	}
}

func TestGoogleSubnetInventoryInterrupted(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "cancel page"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := subnetInventoryPages(t, r, []string{`{}`}, nil)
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
			got, err := c.readCompleteSubnetInventory(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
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

func TestGoogleSubnetInventoryDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.readCompleteSubnetInventory(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop network observation", err, calls)
			}
		})
	}
}

func TestGoogleSubnetInventoryHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleSubnetInventoryProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad network HTTPS request")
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
				_, _ = io.WriteString(w, subnetInventoryPage(subnetInventoryItem("7001", "first-subnet"), ""))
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
			raw, err := reader.subnetInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS network read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted network evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("network HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleSubnetInventoryCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/subnetworks", "https://other.invalid/compute/v1/projects/example-project/aggregated/subnetworks", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/subnetworks", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/subnetworks/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleSubnetInventoryHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe network capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe network request accepted")
			}
		}
	}
	calls := 0
	transport := &googleSubnetInventoryHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/subnetworks?maxResults=500", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded network page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("network aggregate byte bound reset")
	}
}

// This optional probe is read-only and emits no target identifiers or payloads.
func TestGoogleSubnetInventoryInstalled(t *testing.T) {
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
		raw, err := c.readCompleteSubnetInventory(ctx, common)
		var items []subnetAbsenceWire
		if err != nil || decodeNetworkProviderJSON(raw, &items) != nil || items == nil {
			t.Fatal("official subnet inventory compatibility failed")
		}
		t.Logf("verified complete subnet inventory: %d rows", len(items))
	}
}

func TestGoogleSubnetInventoryEmptyScopesAndRegionalNames(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := subnetInventoryPage(subnetInventoryItem("7001", "shared-name"), "next")
	second := strings.ReplaceAll(subnetInventoryPage(subnetInventoryItem("7002", "shared-name"), ""), "us-central1", "us-east1")
	calls := subnetInventoryPages(t, r, []string{`{"items":{"regions/us-central1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"one"}`, first, second}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := r.subnetInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
	var rows []subnetAbsenceWire
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 2 || *calls != 3 || rows[0].Region == rows[1].Region {
		t.Fatal("valid regional inventory rejected", err)
	}
}
