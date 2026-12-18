// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const fictionalRouteFilter = `network eq ".*\bhttps://www\.googleapis\.com/compute/v1/projects/example\-project/global/networks/ctrldb\-example\-network\b.*"`

const fictionalRouteNetwork = "projects/example-project/global/networks/ctrldb-example-network"

func subnetRoutePages(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		i := calls
		calls++
		if i >= len(pages) {
			t.Fatal("unexpected route retry or page")
		}
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/routes" || req.URL.Query().Get("fields") != "items(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,nextHopNetwork,priority,tags),nextPageToken,warning(code)" || req.URL.Query().Get("filter") != fictionalRouteFilter || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("wrong route capability")
		}
		for k := range req.URL.Query() {
			if k != "fields" && k != "filter" && k != "maxResults" && k != "pageToken" {
				t.Fatal("extra query option", k)
			}
		}
		if (i == 0 && req.URL.Query().Has("pageToken")) || (i == 1 && req.URL.Query().Get("pageToken") != "second") {
			t.Fatal("wrong page cursor")
		}
		return inheritedRoleHTTPResponse(req, pages[i], statuses[i]), nil
	})
	return &calls
}

func TestGoogleSubnetRoutesCanonicalPages(t *testing.T) {
	target, prior, _ := subnetRouteDeltaFixture(t, true)
	rows := string(routeDeltaJSON(t, prior))
	var items []json.RawMessage
	if json.Unmarshal([]byte(rows), &items) != nil || len(items) != 2 {
		t.Fatal("fixture")
	}
	// Provider empty tags must have the same domain representation as SDK omission.
	first := strings.Replace(string(items[0]), `"tags":null`, `"tags":[]`, 1)
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := subnetRoutePages(t, r, []string{`{"items":[` + first + `],"nextPageToken":"second"}`, `{"items":[` + string(items[1]) + `]}`}, []int{200, 200})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	got, err := c.readSubnetRoutes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, fictionalRouteNetwork)
	if err != nil || *calls != 2 {
		t.Fatal("route list failed", err)
	}
	want, e := parseSubnetRouteBaseline([]byte(rows), target.target, fixedClock())
	actual, e2 := parseSubnetRouteBaseline(got, target.target, fixedClock())
	a, _ := json.Marshal(actual)
	b, _ := json.Marshal(want)
	if e != nil || e2 != nil || !bytes.Equal(a, b) {
		t.Fatal("canonical route evidence changed", e, e2, string(got))
	}
	if actual[1].Priority == nil || *actual[1].Priority != 0 || actual[0].Tags != nil {
		t.Fatal("zero priority or omitted tags changed")
	}
}

func TestGoogleSubnetRoutesRejectPartialEvidence(t *testing.T) {
	_, prior, _ := subnetRouteDeltaFixture(t, true)
	good := `{"items":` + string(routeDeltaJSON(t, prior)) + `}`
	for _, fault := range []string{"403", "429", "503", "late denied", "malformed", "null", "unknown", "items case", "token case", "duplicate", "folded", "item case", "null scalar", "wrong network", "duplicate id", "duplicate name", "token cycle", "warning", "warning case", "null items", "oversized", "late oversized"} {
		t.Run(fault, func(t *testing.T) {
			pages, statuses := []string{good}, []int{200}
			switch fault {
			case "403", "429", "503":
				statuses[0] = map[string]int{"403": 403, "429": 429, "503": 503}[fault]
				pages[0] = `{"error":{"message":"SYNTHETIC_SECRET"}}`
			case "late denied":
				pages = []string{strings.TrimSuffix(good, "}") + `,"nextPageToken":"second"}`, `{"error":{"message":"SYNTHETIC_SECRET"}}`}
				statuses = []int{200, 403}
			case "malformed":
				pages[0] = "{"
			case "null":
				pages[0] = "null"
			case "unknown":
				pages[0] = `{"extra":true,` + good[1:]
			case "items case":
				pages[0] = strings.Replace(good, `"items"`, `"Items"`, 1)
			case "token case":
				pages[0] = strings.TrimSuffix(good, "}") + `,"NextPageToken":"second"}`
			case "duplicate":
				pages[0] = `{"items":[],` + good[1:]
			case "folded":
				pages[0] = `{"Items":[],` + good[1:]
			case "item case":
				pages[0] = strings.Replace(good, `"priority":`, `"Priority":`, 1)
			case "null scalar":
				pages[0] = strings.Replace(good, `"priority":1000`, `"priority":null`, 1)
			case "wrong network":
				pages[0] = strings.ReplaceAll(good, "ctrldb-example-network", "foreign-network")
			case "duplicate id":
				pages[0] = strings.ReplaceAll(good, `"id":"7002"`, `"id":"7001"`)
			case "duplicate name":
				pages[0] = strings.ReplaceAll(good, prior[1].Name, prior[0].Name)
			case "token cycle":
				pages = []string{`{"nextPageToken":"second"}`, `{"nextPageToken":"second"}`}
				statuses = []int{200, 200}
			case "warning":
				pages[0] = `{"warning":{"code":"UNREACHABLE"}}`
			case "warning case":
				pages[0] = `{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`
			case "null items":
				pages[0] = `{"items":null}`
			case "oversized":
				pages[0] = strings.Repeat(" ", int(readStdoutLimit)+1)
			case "late oversized":
				pages = []string{`{"nextPageToken":"second"}` + strings.Repeat(" ", int(readStdoutLimit)/2), `{}` + strings.Repeat(" ", int(readStdoutLimit)/2)}
				statuses = []int{200, 200}
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := subnetRoutePages(t, r, pages, statuses)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			raw, err := c.readSubnetRoutes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, fictionalRouteNetwork)
			if err == nil || len(raw) != 0 || *calls != len(pages) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe partial route inventory", err, *calls)
			}
		})
	}
}

func TestGoogleSubnetRoutesAdmissionAndCancellation(t *testing.T) {
	for _, fault := range []string{"account", "project", "network", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			network := fictionalRouteNetwork
			if fault == "account" {
				common.account = "foreign@example.com"
			}
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "network" {
				network = "projects/foreign-project/global/networks/example-network"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readSubnetRoutes(ctx, common, network)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe admission", err, calls)
			}
		})
	}
}

func TestGoogleSubnetRoutesCapability(t *testing.T) {
	for _, fault := range []string{"host", "project", "method", "filter", "extra", "duplicate", "body", "conditional", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/routes", nil)
			q := url.Values{"maxResults": {"500"}, "filter": {fictionalRouteFilter}}
			switch fault {
			case "host":
				req.URL.Host = "foreign.invalid"
			case "project":
				req.URL.Path = strings.ReplaceAll(req.URL.Path, "example-project", "foreign-project")
			case "method":
				req.Method = "POST"
			case "filter":
				q.Set("filter", "name = example")
			case "extra":
				q.Set("returnPartialSuccess", "true")
			case "duplicate":
				q.Add("filter", q.Get("filter"))
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL.User = url.User("foreign")
			case "host override":
				req.Host = "foreign.invalid"
			}
			req.URL.RawQuery = q.Encode()
			tr := &googleSubnetRoutesHTTP{project: "example-project", network: fictionalRouteNetwork, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request escaped"); return nil, nil })}
			if _, err := tr.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleSubnetRoutesInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	network := os.Getenv("CTRLDB_TEST_GOOGLE_ABSENT_ROUTE_NETWORK")
	if filename == "" || network == "" {
		t.Skip("explicit authorized absent network not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.account == "" || common.project == "" || common.projectNumber == "" {
		t.Fatal("explicit live identity required")
	}
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for range 2 {
		raw, err := c.readSubnetRoutes(ctx, common, network)
		if err != nil || string(raw) != "[]\n" {
			t.Fatal("scoped absent-network route compatibility failed")
		}
	}
	t.Log("verified two fresh complete empty filtered inventories; nonempty provider projection not exercised")
}

func TestGoogleSubnetRoutesEmptyPagesAndLateCancel(t *testing.T) {
	for _, mode := range []string{"empty", "empty first page", "late cancel"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			_, prior, _ := subnetRouteDeltaFixture(t, false)
			pages := []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}
			statuses := []int{200}
			if mode != "empty" {
				pages = []string{`{"nextPageToken":"second","warning":{"code":"NO_RESULTS_ON_PAGE"}}`, `{"items":` + string(routeDeltaJSON(t, prior)) + `}`}
				statuses = []int{200, 200}
			}
			calls := subnetRoutePages(t, r, pages, statuses)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "late cancel" {
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					resp, err := base.RoundTrip(req)
					if req.URL.Host == "compute.googleapis.com" && *calls == 2 {
						cancel()
					}
					return resp, err
				})
			}
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			raw, err := c.readSubnetRoutes(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, fictionalRouteNetwork)
			if *calls != len(pages) {
				t.Fatal("missing page", *calls)
			}
			if mode == "late cancel" {
				if err == nil || len(raw) != 0 {
					t.Fatal("partial result after cancellation")
				}
				return
			}
			var rows []networkRouteWire
			if err != nil || decodeSubnetRouteInventory(raw, &rows) != nil || rows == nil {
				t.Fatal("empty page rejected", err)
			}
			want := 0
			if mode == "empty first page" {
				want = 1
			}
			if len(rows) != want {
				t.Fatal("false absence", len(rows))
			}
		})
	}
}
