// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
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

func googleSubnetItem(region, name, cidr string) string {
	return `{"name":"` + name + `","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `","ipCidrRange":"` + cidr + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `/subnetworks/` + name + `"}`
}
func subnetPage(items, token string) string {
	return `{"items":{"regions/us-central1":{"subnetworks":[` + items + `]}},"nextPageToken":"` + token + `"}`
}
func subnetPagesFixture(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/subnetworks" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("fields") != googleSubnetsProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Has("includeAllScopes") || req.URL.Query().Has("serviceProjectNumber") || req.URL.Query().Has("views") {
			t.Fatal("incorrect subnet request")
		}
		if i >= len(pages) {
			t.Fatal("subnet list retried or overran pages")
		}
		status := 200
		if i < len(statuses) {
			status = statuses[i]
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return calls
}

func TestGoogleSubnetsAllRegionsAndSecondaryRanges(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := strings.TrimSuffix(googleSubnetItem("us-central1", "same-name", "10.10.0.0/24"), "}") + `,"secondaryIpRanges":[{"ipCidrRange":"10.11.0.0/24"}]}`
	second := googleSubnetItem("us-central1", "second-name", "10.12.0.0/24")
	east := googleSubnetItem("us-east1", "same-name", "10.13.0.0/24")
	calls := subnetPagesFixture(t, reader, []string{subnetPage(first, "next"), `{"items":{"regions/us-central1":{"subnetworks":[` + second + `]},"regions/us-east1":{"subnetworks":[` + east + `]},"regions/asia-south1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost subnet pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	ranges, resources, err := c.readSubnets(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"})
	if err != nil || len(resources) != 3 || len(ranges) != 4 || *calls != 2 {
		t.Fatal("incomplete subnet discovery", err)
	}
	if resources[2].Location != "us-east1" || ranges[1].CIDR != "10.11.0.0/24" || !ranges[1].Secondary || ranges[0].Secondary || resources[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/same-name" {
		t.Fatal("canonical subnet mapping changed")
	}
}

func TestGoogleSubnetsRejectPartialAndAmbiguous(t *testing.T) {
	item := googleSubnetItem("us-central1", "example-subnet", "10.10.0.0/24")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{subnetPage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate subnet", []string{subnetPage(item, "next"), subnetPage(item, "")}, nil},
		{"unreachable", []string{`{"unreachables":["regions/us-east1"]}`}, nil},
		{"scope partial", []string{`{"items":{"regions/us-central1":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"top partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory scope", []string{`{"items":{"regions/us-central1":{"subnetworks":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"contradictory top", []string{strings.TrimSuffix(subnetPage(item, ""), "}") + `,"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"wrong scope", []string{strings.Replace(subnetPage(item, ""), `"regions/us-central1":`, `"regions/us-east1":`, 1)}, nil},
		{"global scope", []string{`{"items":{"global":{}}}`}, nil},
		{"foreign project", []string{strings.ReplaceAll(subnetPage(item, ""), "example-project", "foreign-project")}, nil},
		{"foreign host", []string{strings.ReplaceAll(subnetPage(item, ""), "www.googleapis.com", "other.invalid")}, nil},
		{"wrong name", []string{subnetPage(strings.Replace(item, `"name":"example-subnet"`, `"name":"other-subnet"`, 1), "")}, nil},
		{"invalid cidr", []string{subnetPage(strings.ReplaceAll(item, "10.10.0.0/24", "10.10.0.1/24"), "")}, nil},
		{"invalid secondary", []string{subnetPage(strings.TrimSuffix(item, "}")+`,"secondaryIpRanges":[{"ipCidrRange":"bad"}]}`, "")}, nil},
		{"duplicate secondary", []string{subnetPage(strings.TrimSuffix(item, "}")+`,"secondaryIpRanges":[{"ipCidrRange":"10.10.0.0/24"}]}`, "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil},
		{"null scope", []string{`{"items":{"regions/us-central1":null}}`}, nil},
		{"null subnet", []string{subnetPage("null", "")}, nil},
		{"null secondary", []string{subnetPage(strings.TrimSuffix(item, "}")+`,"secondaryIpRanges":[null]}`, "")}, nil},
		{"null ranges", []string{subnetPage(strings.TrimSuffix(item, "}")+`,"secondaryIpRanges":null}`, "")}, nil},
		{"null unreachables", []string{`{"unreachables":null}`}, nil},
		{"duplicate scope", []string{`{"items":{"regions/us-central1":{},"regions/us-central1":{}}}`}, nil},
		{"duplicate field", []string{subnetPage(strings.Replace(item, `"name":`, `"name":"other", "name":`, 1), "")}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"unknown scope field", []string{`{"items":{"regions/us-central1":{"extra":true}}}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := subnetPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.subnets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatal("partial subnet evidence accepted/retried", err, *calls)
			}
		})
	}
}

// Go's case-insensitive JSON matching must not hide fields that the generated
// protobuf decoder discards, especially inventories and pagination tokens.
func TestGoogleSubnetsRejectWrongCaseProjection(t *testing.T) {
	item := googleSubnetItem("us-central1", "example-subnet", "10.10.0.0/24")
	secondary := strings.TrimSuffix(item, "}") + `,"secondaryIpRanges":[{"ipCidrRange":"10.11.0.0/24"}]}`
	for _, tc := range []struct{ name, raw string }{
		{"items", strings.Replace(subnetPage(item, ""), `"items"`, `"Items"`, 1)},
		{"subnetworks", strings.Replace(subnetPage(item, ""), `"subnetworks"`, `"Subnetworks"`, 1)},
		{"token", strings.Replace(subnetPage(item, "next"), `"nextPageToken"`, `"NextPageToken"`, 1)},
		{"secondary", strings.Replace(subnetPage(secondary, ""), `"secondaryIpRanges"`, `"SecondaryIpRanges"`, 1)},
		{"folded name", subnetPage(strings.Replace(item, `"name":`, `"Name":"example-subnet","name":`, 1), "")},
		{"warning", `{"items":{"regions/us-central1":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := subnetPagesFixture(t, r, []string{tc.raw}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := r.subnets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || *calls != 1 {
				t.Fatal("case-mismatched projection accepted", err, *calls)
			}
		})
	}
}

func TestGoogleSubnetsEmptyScopesAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := subnetPagesFixture(t, reader, []string{`{"items":{"regions/us-central1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"next"}`, `{}`, `{"items":{}}`, `{"unreachables":[]}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleSubnets(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatal("empty/reused subnets incorrect", err, *calls)
		}
	}
	check(context.Background(), 2)
	check(context.Background(), 2)
	check(withFreshReads(context.Background()), 3)
	noteProviderMutation("project")
	check(context.Background(), 4)
	now = now.Add(readDedupWindow)
	check(context.Background(), 5)
}
func TestGoogleSubnetsDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleSubnets(ctx, target)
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

func TestGoogleSubnetsInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.Account == "" || target.Project == "" || target.ProjectNumber == "" {
		t.Fatal("explicit live identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := newGoogleIdentityReader(filename).subnets(ctx, target)
	var values []subnetWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official network compatibility failed")
	}
}

func TestGoogleSubnetsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleSubnetsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				_, _ = io.WriteString(w, subnetPage(googleSubnetItem("us-central1", "example-subnet", "10.10.0.0/24"), ""))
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
			raw, err := reader.subnets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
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

func TestGoogleSubnetsCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/subnetworks", "https://other.invalid/compute/v1/projects/example-project/aggregated/subnetworks", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/subnetworks", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/subnetworks/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleSubnetsHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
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
	transport := &googleSubnetsHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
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

func TestGoogleSubnetsCanonicalRoundTrip(t *testing.T) {
	raw := subnetPage(googleSubnetItem("us-central1", "example-subnet", "10.10.0.0/24"), "")
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	subnetPagesFixture(t, reader, []string{raw}, nil)
	got, err := reader.subnets(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
	var values []subnetWire
	if err != nil || json.Unmarshal(got, &values) != nil || len(values) != 1 {
		t.Fatal("canonical wire lost", err)
	}
	// No new protobuf field naming or enum representation reaches the old parser.
	if !strings.Contains(string(got), `"ipCidrRange":"10.10.0.0/24"`) || strings.Contains(string(got), "ip_cidr_range") {
		t.Fatal("canonical wire changed")
	}
}
