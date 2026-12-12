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

func googleInstanceItem(zone, name string) string {
	return `{"name":"` + name + `","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/` + zone + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/` + zone + `/instances/` + name + `"}`
}
func instancePage(items, token string) string {
	return `{"items":{"zones/us-central1-a":{"instances":[` + items + `]}},"nextPageToken":"` + token + `"}`
}
func instancePagesFixture(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("fields") != googleInstancesProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Has("includeAllScopes") || req.URL.Query().Has("serviceProjectNumber") || req.URL.Query().Has("views") {
			t.Fatal("incorrect instance request")
		}
		if i >= len(pages) {
			t.Fatal("instance list retried or overran pages")
		}
		status := 200
		if i < len(statuses) {
			status = statuses[i]
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return calls
}

func TestGoogleInstancesAllZonesAndIdentity(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := instancePagesFixture(t, reader, []string{instancePage(googleInstanceItem("us-central1-a", "same-name"), "next"), `{"items":{"zones/us-central1-a":{"instances":[` + googleInstanceItem("us-central1-a", "second-name") + `]},"zones/us-east1-b":{"instances":[` + googleInstanceItem("us-east1-b", "same-name") + `]},"zones/asia-south1-c":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	resources, err := c.readInstances(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
	if err != nil || len(resources) != 3 || *calls != 2 {
		t.Fatal("incomplete instance discovery", err)
	}
	if resources[0].Kind != observation.ResourceInstance || resources[0].Name != "same-name" || resources[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/same-name" || resources[1].Name != "second-name" || resources[2].Location != "us-east1-b" {
		t.Fatal("instance identity changed")
	}
}

func TestGoogleInstancesRejectPartialAndAmbiguous(t *testing.T) {
	item := googleInstanceItem("us-central1-a", "example-instance")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{instancePage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate instance", []string{instancePage(item, "next"), instancePage(item, "")}, nil},
		{"unreachable", []string{`{"unreachables":["zones/us-east1-b"]}`}, nil},
		{"scope partial", []string{`{"items":{"zones/us-central1-a":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"top partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory scope", []string{`{"items":{"zones/us-central1-a":{"instances":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"contradictory top", []string{strings.TrimSuffix(instancePage(item, ""), "}") + `,"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"wrong scope", []string{strings.Replace(instancePage(item, ""), `"zones/us-central1-a":`, `"zones/us-east1-b":`, 1)}, nil},
		{"global scope", []string{`{"items":{"global":{}}}`}, nil},
		{"unsafe zone component", []string{`{"items":{"zones/../other":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"foreign project", []string{strings.ReplaceAll(instancePage(item, ""), "example-project", "foreign-project")}, nil},
		{"foreign host", []string{strings.ReplaceAll(instancePage(item, ""), "www.googleapis.com", "other.invalid")}, nil},
		{"wrong name", []string{instancePage(strings.Replace(item, `"name":"example-instance"`, `"name":"other-instance"`, 1), "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil},
		{"null scope", []string{`{"items":{"zones/us-central1-a":null}}`}, nil},
		{"null instance", []string{instancePage("null", "")}, nil},
		{"null unreachables", []string{`{"unreachables":null}`}, nil},
		{"duplicate scope", []string{`{"items":{"zones/us-central1-a":{},"zones/us-central1-a":{}}}`}, nil},
		{"duplicate field", []string{instancePage(strings.Replace(item, `"name":`, `"name":"other", "name":`, 1), "")}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"unknown scope field", []string{`{"items":{"zones/us-central1-a":{"extra":true}}}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := instancePagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.instances(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatal("partial instance evidence accepted/retried", err, *calls)
			}
		})
	}
}

func TestGoogleInstancesEmptyScopesAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := instancePagesFixture(t, reader, []string{`{"items":{"zones/us-central1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"next"}`, `{}`, `{"items":{}}`, `{"unreachables":[]}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleInstances(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatal("empty/reused instances incorrect", err, *calls)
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
func TestGoogleInstancesDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleInstances(ctx, target)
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

func TestGoogleInstancesInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).instances(ctx, target)
	var values []namedZonalWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official instance compatibility failed")
	}
}

func TestGoogleInstancesHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleInstancesProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				_, _ = io.WriteString(w, instancePage(googleInstanceItem("us-central1-a", "example-instance"), ""))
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
			raw, err := reader.instances(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS instance read failed", err)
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

func TestGoogleInstancesCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/instances", "https://other.invalid/compute/v1/projects/example-project/aggregated/instances", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances/us-central1-a"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleInstancesHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe instance capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe instance request accepted")
			}
		}
	}
	calls := 0
	transport := &googleInstancesHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances?maxResults=500", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded instance page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("instance aggregate byte bound reset")
	}
}

func TestGoogleInstancesCanonicalRoundTrip(t *testing.T) {
	raw := instancePage(googleInstanceItem("us-central1-a", "example-instance"), "")
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	instancePagesFixture(t, reader, []string{raw}, nil)
	got, err := reader.instances(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
	var values []namedZonalWire
	if err != nil || json.Unmarshal(got, &values) != nil || len(values) != 1 {
		t.Fatal("canonical wire lost", err)
	}
	// The original instance wire fields remain available to the unchanged parser.
	if values[0].Name != "example-instance" || values[0].Zone != "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a" {
		t.Fatal("canonical wire changed")
	}
}
