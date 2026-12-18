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

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func googleResourcePolicyItem(region, name string) string {
	return `{"name":"` + name + `","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `/resourcePolicies/` + name + `"}`
}
func resourcePolicyPage(items, token string) string {
	return `{"items":{"regions/us-central1":{"resourcePolicies":[` + items + `]}},"nextPageToken":"` + token + `"}`
}
func resourcePolicyPagesFixture(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/resourcePolicies" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("fields") != googleResourcePoliciesProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Get("includeAllScopes") != "true" || req.URL.Query().Has("serviceProjectNumber") || req.URL.Query().Has("views") {
			t.Fatal("incorrect resource policy request")
		}
		if i >= len(pages) {
			t.Fatal("resource policy list retried or overran pages")
		}
		status := 200
		if i < len(statuses) {
			status = statuses[i]
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return calls
}

func TestGoogleResourcePoliciesAllRegionsAndIdentity(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := resourcePolicyPagesFixture(t, reader, []string{resourcePolicyPage(googleResourcePolicyItem("us-central1", "same-name"), "next"), `{"items":{"regions/us-central1":{"resourcePolicies":[` + googleResourcePolicyItem("us-central1", "second-name") + `]},"regions/us-east1":{"resourcePolicies":[` + googleResourcePolicyItem("us-east1", "same-name") + `]},"regions/asia-south1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"global":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	resources, err := c.readResourcePolicies(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
	if err != nil || len(resources) != 3 || *calls != 2 {
		t.Fatal("incomplete resource policy discovery", err)
	}
	if resources[0].Kind != observation.ResourceResourcePolicy || resources[0].Name != "same-name" || resources[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/resourcePolicies/same-name" || resources[1].Name != "second-name" || resources[2].Location != "us-east1" {
		t.Fatal("resource policy identity changed")
	}
}

func TestGoogleResourcePoliciesRejectPartialAndAmbiguous(t *testing.T) {
	item := googleResourcePolicyItem("us-central1", "example-policy")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{resourcePolicyPage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate resourcePolicy", []string{resourcePolicyPage(item, "next"), resourcePolicyPage(item, "")}, nil},
		{"unreachable", []string{`{"unreachables":["regions/us-east1"]}`}, nil},
		{"scope partial", []string{`{"items":{"regions/us-central1":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"top partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory scope", []string{`{"items":{"regions/us-central1":{"resourcePolicies":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"contradictory top", []string{strings.TrimSuffix(resourcePolicyPage(item, ""), "}") + `,"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"wrong scope", []string{strings.Replace(resourcePolicyPage(item, ""), `"regions/us-central1":`, `"regions/us-east1":`, 1)}, nil},
		{"zonal scope without empty evidence", []string{`{"items":{"zones/us-central1-a":{}}}`}, nil},
		{"unsafe region component", []string{`{"items":{"regions/../other":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"foreign project", []string{strings.ReplaceAll(resourcePolicyPage(item, ""), "example-project", "foreign-project")}, nil},
		{"foreign host", []string{strings.ReplaceAll(resourcePolicyPage(item, ""), "www.googleapis.com", "other.invalid")}, nil},
		{"wrong name", []string{resourcePolicyPage(strings.Replace(item, `"name":"example-policy"`, `"name":"other-policy"`, 1), "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil},
		{"null scope", []string{`{"items":{"regions/us-central1":null}}`}, nil},
		{"null resourcePolicy", []string{resourcePolicyPage("null", "")}, nil},
		{"null unreachables", []string{`{"unreachables":null}`}, nil},
		{"duplicate scope", []string{`{"items":{"regions/us-central1":{},"regions/us-central1":{}}}`}, nil},
		{"duplicate field", []string{resourcePolicyPage(strings.Replace(item, `"name":`, `"name":"other", "name":`, 1), "")}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"unknown scope field", []string{`{"items":{"regions/us-central1":{"extra":true}}}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := resourcePolicyPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.resourcePolicies(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatal("partial resource policy evidence accepted/retried", err, *calls)
			}
		})
	}
}

func TestGoogleResourcePoliciesEmptyScopesAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := resourcePolicyPagesFixture(t, reader, []string{`{"items":{"regions/us-central1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"next"}`, `{}`, `{"items":{}}`, `{"unreachables":[]}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleResourcePolicies(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatal("empty/reused resource policies incorrect", err, *calls)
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
func TestGoogleResourcePoliciesDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleResourcePolicies(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop resource policy observation", err, calls)
			}
		})
	}
}

func TestGoogleResourcePoliciesInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).resourcePolicies(ctx, target)
	var values []namedRegionalWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official resource policy compatibility failed")
	}
}

func TestGoogleResourcePoliciesHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleResourcePoliciesProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad resource policy HTTPS request")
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
				_, _ = io.WriteString(w, resourcePolicyPage(googleResourcePolicyItem("us-central1", "example-policy"), ""))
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
			raw, err := reader.resourcePolicies(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS resource policy read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted resource policy evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("resource policy HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleResourcePoliciesCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/resourcePolicies", "https://other.invalid/compute/v1/projects/example-project/aggregated/resourcePolicies", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/resourcePolicies", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/resourcePolicies/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleResourcePoliciesHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe resource policy capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500&includeAllScopes=true", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe resource policy request accepted")
			}
		}
	}
	calls := 0
	transport := &googleResourcePoliciesHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/resourcePolicies?maxResults=500&includeAllScopes=true", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded resource policy page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("resource policy aggregate byte bound reset")
	}
}

func TestGoogleResourcePoliciesCanonicalRoundTrip(t *testing.T) {
	raw := resourcePolicyPage(googleResourcePolicyItem("us-central1", "example-policy"), "")
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	resourcePolicyPagesFixture(t, reader, []string{raw}, nil)
	got, err := reader.resourcePolicies(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
	var values []namedRegionalWire
	if err != nil || json.Unmarshal(got, &values) != nil || len(values) != 1 {
		t.Fatal("canonical wire lost", err)
	}
	// The original resource policy wire fields remain available to the unchanged parser.
	if values[0].Name != "example-policy" || values[0].Region != "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1" {
		t.Fatal("canonical wire changed")
	}
}

func TestGoogleResourcePoliciesRejectNonRegionalIdentity(t *testing.T) {
	item := googleResourcePolicyItem("us-central1", "example-policy")
	for _, raw := range []string{
		`{"items":{"global":{"resourcePolicies":[` + item + `]}}}`,
		`{"items":{"global":{}}}`,
		`{"items":{"zones/us-central1-a":{"resourcePolicies":[` + item + `]}}}`,
		resourcePolicyPage(strings.Replace(item, `"region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1",`, "", 1), ""),
		resourcePolicyPage(strings.ReplaceAll(item, "regions/us-central1/resourcePolicies", "global/resourcePolicies"), ""),
	} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		resourcePolicyPagesFixture(t, r, []string{raw}, nil)
		if raw, err := r.resourcePolicies(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}); err == nil || len(raw) != 0 {
			t.Fatal("nonregional policy accepted")
		}
	}
}
