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

	"encoding/json"
)

func googlePendingOperationItem(name string) string {
	return `{"status":"RUNNING","name":"` + name + `","id":"18446744073709551615"}`
}

func pendingOperationPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "compute.googleapis.com" || request.URL.Path != "/compute/v1/projects/example-project/global/operations" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/compute/v1/projects/example-project/global/operations" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googlePendingOperationsProjection || request.URL.Query().Get("maxResults") != "500" || request.URL.Query().Get("filter") != "status != DONE" || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect pending operation request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected pending operation retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGooglePendingOperationsScopesPaginationAndCanonicalEvidence(t *testing.T) {
	for _, scope := range []googleOperationScope{{kind: "global"}, {kind: "regions", location: "us-central1"}, {kind: "zones", location: "us-central1-a"}} {
		path, _ := scope.path()
		t.Run(path, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/"+path+"/operations" || req.URL.Query().Get("filter") != "status != DONE" || req.URL.Query().Get("fields") != googlePendingOperationsProjection || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong scope/filter")
				}
				body := `{"items":[` + googlePendingOperationItem("operation-one") + `],"nextPageToken":"next"}`
				if calls == 2 {
					if req.URL.Query().Get("pageToken") != "next" {
						t.Fatal("lost page")
					}
					body = `{"items":[{}, {"status":"DONE","id":"123"}]}`
				} else if calls > 2 {
					t.Fatal("extra dispatch")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			got, err := r.pendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, scope)
			legacy := `[{"id":"18446744073709551615","name":"operation-one","status":"RUNNING"},{},{"id":"123","status":"DONE"}]`
			gotHash, _ := iamHashCanonical([]json.RawMessage{got})
			wantHash, _ := iamHashCanonical([]json.RawMessage{json.RawMessage(legacy)})
			if err != nil || calls != 2 || string(got) != legacy || gotHash != wantHash {
				t.Fatal("operation entries or canonical evidence changed", err)
			}
		})
	}
}

func TestGooglePendingOperationsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googlePendingOperationItem("operation-first")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := pendingOperationPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.pendingOperations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid pending operation list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGooglePendingOperationsEmptyPagesAndAlwaysFresh(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := pendingOperationPagesFixture(t, r, []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"next"}`, `{}`, `{}`}, nil)
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	for _, want := range []int{2, 3} {
		got, err := c.googlePendingOperations(context.Background(), target, googleOperationScope{kind: "global"})
		if err != nil || string(got) != "[]" || *calls != want {
			t.Fatal("activity observation reused or lost page", err)
		}
	}
}

func TestGooglePendingOperationsDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googlePendingOperations(ctx, target, googleOperationScope{kind: "global"})
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop pending operation observation", err, calls)
			}
		})
	}
}

func TestGooglePendingOperationsInstalled(t *testing.T) {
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
	for _, scope := range []googleOperationScope{{kind: "global"}, {kind: "regions", location: os.Getenv("CTRLDB_TEST_GOOGLE_REGION")}, {kind: "zones", location: os.Getenv("CTRLDB_TEST_GOOGLE_ZONE")}} {
		raw, err := newGoogleIdentityReader(filename).pendingOperations(ctx, target, scope)
		var values []json.RawMessage
		if err != nil || decodeNetworkProviderJSON(raw, &values) != nil || values == nil {
			t.Fatal("official pending operation compatibility failed", scope.kind)
		}
	}
}

func TestGooglePendingOperationsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googlePendingOperationsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad pending operation HTTPS request")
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
				_, _ = io.WriteString(w, `{"items":[`+googlePendingOperationItem("operation-first")+`]}`)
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
			raw, err := reader.pendingOperations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS pending operation read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted pending operation evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("pending operation HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGooglePendingOperationsCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/global/operations", "https://other.invalid/compute/v1/projects/example-project/global/operations", "http://compute.googleapis.com/compute/v1/projects/example-project/global/operations", "https://compute.googleapis.com/compute/v1/projects/example-project/global/operations/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googlePendingOperationsHTTP{project: "example-project", scopePath: "global", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe pending operation capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500&filter=status%20%21%3D%20DONE", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe pending operation request accepted")
			}
		}
	}
	calls := 0
	transport := &googlePendingOperationsHTTP{project: "example-project", scopePath: "global", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/operations?maxResults=500&filter=status%20%21%3D%20DONE", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded pending operation page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("pending operation aggregate byte bound reset")
	}
}

func TestGooglePendingOperationsRejectUnsafeCapabilities(t *testing.T) {
	for _, test := range []struct{ method, query string }{
		{"POST", "maxResults=500&filter=status%20%21%3D%20DONE"},
		{"GET", "maxResults=500"},
		{"GET", "maxResults=500&filter=status%3DDONE"},
		{"GET", "maxResults=500&filter=status%20%21%3D%20DONE&filter=status%3DDONE"},
		{"GET", "maxResults=500&filter=status%20%21%3D%20DONE&returnPartialSuccess=true"},
	} {
		transport := &googlePendingOperationsHTTP{project: "example-project", scopePath: "global", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
		req, _ := http.NewRequest(test.method, "https://compute.googleapis.com/compute/v1/projects/example-project/global/operations?"+test.query, nil)
		if _, err := transport.RoundTrip(req); err == nil {
			t.Fatal("unsafe operation capability accepted")
		}
	}
	for _, scope := range []googleOperationScope{{kind: "aggregated"}, {kind: "global", location: "us-central1"}, {kind: "zones", location: "../foreign"}, {kind: "regions"}} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid scope dispatched"); return nil, nil })
		if raw, err := r.pendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, scope); err == nil || len(raw) != 0 {
			t.Fatal("invalid scope accepted")
		}
	}
}
