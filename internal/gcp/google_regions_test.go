// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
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

func googleRegionItem(name, status string) string {
	return `{"name":"` + name + `","status":"` + status + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + name + `"}`
}

func regionPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/compute/v1/projects/example-project/regions" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleRegionsProjection || request.URL.Query().Get("maxResults") != "500" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect region request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected region retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleRegionsPreserveAvailabilityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	old := strings.TrimSuffix(googleRegionItem("europe-west1", "DOWN"), "}") + `,"deprecated":{"state":"DEPRECATED"}}`
	calls := regionPagesFixture(t, reader, []string{`{"items":[` + googleRegionItem("us-central1", "UP") + `],"nextPageToken":"next"}`, `{"items":[` + googleRegionItem("asia-south1", "DOWN") + `,` + old + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost region pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readRegions(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 3 || got[0].Availability != observation.AvailabilityUp || got[1].Availability != observation.AvailabilityDown || got[2].Availability != observation.AvailabilityDeprecated || *calls != 2 {
		t.Fatalf("availability changed: %v %v", got, err)
	}
	if got[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1" {
		t.Fatal("canonical provider ID changed")
	}
}

func TestGoogleRegionsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleRegionItem("us-central1", "UP")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate region", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"foreign", []string{`{"items":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"unknown status", []string{`{"items":[` + strings.ReplaceAll(item, `"UP"`, `"UNKNOWN"`) + `]}`}, nil},
		{"missing status", []string{`{"items":[` + strings.ReplaceAll(item, `"status":"UP",`, ``) + `]}`}, nil},
		{"bad deprecation", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"deprecated":{"state":"UNKNOWN"}}]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := regionPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.regions(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid region list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleRegionsEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := regionPagesFixture(t, reader, []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"next"}`, `{}`, `{"items":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleRegions(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatalf("empty/reuse: %s %v calls=%d", raw, err, *calls)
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

func TestGoogleRegionsDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleRegions(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop region observation", err, calls)
			}
		})
	}
}

func TestGoogleRegionsInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).regions(ctx, target)
	var values []regionWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || len(values) == 0 {
		t.Fatal("official region compatibility failed")
	}
}

func TestGoogleRegionsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "streamed success", "redirect", "deadline", "body deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleRegionsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad region HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "streamed success" || mode == "body deadline" {
					_, _ = io.WriteString(w, `{"items":[`)
					w.(http.Flusher).Flush()
					if mode == "body deadline" {
						<-req.Context().Done()
						return
					}
					_, _ = io.WriteString(w, googleRegionItem("us-central1", "UP")+`]}`)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, `{"items":[`+googleRegionItem("us-central1", "UP")+`]}`)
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
			raw, err := reader.regions(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" || mode == "streamed success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS region read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted region evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("region HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleRegionsCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/regions", "https://other.invalid/compute/v1/projects/example-project/regions", "http://compute.googleapis.com/compute/v1/projects/example-project/regions", "https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleRegionsHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe region capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe region request accepted")
			}
		}
	}
	calls := 0
	transport := &googleRegionsHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/regions?maxResults=500", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded region page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("region aggregate byte bound reset")
	}
}
