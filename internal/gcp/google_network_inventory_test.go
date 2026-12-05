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

func networkInventoryPages(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		index := *calls
		*calls++
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/networks" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.URL.Query().Get("fields") != googleNetworkInventoryProjection || req.URL.Query().Get("maxResults") != "500" {
			t.Fatal("unbound network inventory")
		}
		for key := range req.URL.Query() {
			if key != "fields" && key != "maxResults" && key != "pageToken" {
				t.Fatal("filtered network inventory")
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

func TestGoogleNetworkInventoryPaginationAndFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := `{"items":[{"id":"18446744073709551615","name":"first-network"}],"nextPageToken":"next"}`
	second := `{"items":[{"id":"7002","name":"second-network"}]}`
	calls := networkInventoryPages(t, r, []string{first, second, `{}`}, nil)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" {
			want := ""
			if *calls == 1 {
				want = "next"
			}
			if req.URL.Query().Get("pageToken") != want {
				t.Fatal("pagination token lost")
			}
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	got, err := c.readCompleteNetworkInventory(context.Background(), common)
	want, _ := json.MarshalIndent([]networkAbsenceWire{{ID: "18446744073709551615", Name: "first-network"}, {ID: "7002", Name: "second-network"}}, "", "  ")
	want = append(want, '\n')
	if err != nil || !bytes.Equal(got, want) || *calls != 2 {
		t.Fatal("complete numeric inventory changed", err)
	}
	got, err = c.readCompleteNetworkInventory(context.Background(), common)
	if err != nil || string(got) != "[]\n" || *calls != 3 {
		t.Fatal("network inventory reused", err)
	}
}

func TestGoogleNetworkInventoryRejectsIncompleteEvidence(t *testing.T) {
	item := `{"id":"7001","name":"first-network"}`
	for _, tc := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"SYNTHETIC_SECRET"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}}, {"quota", []string{`{}`}, []int{429}}, {"unavailable", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate name", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[{"id":"7002","name":"first-network"}]}`}, nil},
		{"duplicate id", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[{"id":"7001","name":"second-network"}]}`}, nil},
		{"partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil}, {"null item", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil}, {"unknown", []string{`{"extra":true}`}, nil},
		{"duplicate", []string{`{"items":[],"items":[]}`}, nil}, {"folded", []string{`{"items":[{"id":"7001","ID":"7002","name":"network-one"}]}`}, nil},
		{"token case", []string{`{"NextPageToken":"next"}`}, nil}, {"items case", []string{`{"Items":[` + item + `]}`}, nil},
		{"missing id", []string{`{"items":[{"name":"network-one"}]}`}, nil}, {"numeric id", []string{`{"items":[{"id":7001,"name":"network-one"}]}`}, nil},
		{"overflow", []string{`{"items":[{"id":"18446744073709551616","name":"network-one"}]}`}, nil},
		{"zero id", []string{`{"items":[{"id":"0","name":"network-one"}]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := networkInventoryPages(t, r, tc.pages, tc.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := r.networkInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || *calls != len(tc.pages) {
				t.Fatal("unsafe network evidence or retry", err, *calls)
			}
		})
	}
}

func TestGoogleNetworkInventoryInterrupted(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "cancel page"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := networkInventoryPages(t, r, []string{`{}`}, nil)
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
			got, err := c.readCompleteNetworkInventory(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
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

func TestGoogleNetworkInventoryDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.readCompleteNetworkInventory(ctx, target)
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

func TestGoogleNetworkInventoryHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleNetworkInventoryProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				_, _ = io.WriteString(w, `{"items":[{"id":"7001","name":"first-network"}]}`)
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
			raw, err := reader.networkInventory(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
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

func TestGoogleNetworkInventoryCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/global/networks", "https://other.invalid/compute/v1/projects/example-project/global/networks", "http://compute.googleapis.com/compute/v1/projects/example-project/global/networks", "https://compute.googleapis.com/compute/v1/projects/example-project/global/networks/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleNetworkInventoryHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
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
	transport := &googleNetworkInventoryHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/networks?maxResults=500", nil)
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
func TestGoogleNetworkInventoryInstalled(t *testing.T) {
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
		raw, err := c.readCompleteNetworkInventory(ctx, common)
		var items []networkAbsenceWire
		if err != nil || decodeNetworkProviderJSON(raw, &items) != nil || items == nil {
			t.Fatal("official network inventory compatibility failed")
		}
		t.Logf("verified complete network inventory: %d rows", len(items))
	}
}

func TestGoogleNetworkDeletionReadbackPreservesPartialOperation(t *testing.T) {
	for _, fault := range []string{"none", "original", "replacement", "late original", "late denied", "project drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, submission, done, until := numericDeleteReadbackFixture(t)
			scriptResponseSequence(t, sdk, "compute_networks_list", "[]", "[]")
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", submission.target.Account), identityProjectFixture, 200)
			c.googleIdentity = r
			c.reuseIdentities()
			base, networkReads, projectReads := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projectReads++
					if fault == "project drift" && networkReads == 1 {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.Contains(req.URL.Path, "/operations/") {
					return inheritedRoleHTTPResponse(req, string(done), 200), nil
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				}
				networkReads++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/networks" || req.URL.Query().Get("fields") != googleNetworkInventoryProjection {
					t.Fatal("wrong network readback")
				}
				body, status := `{}`, 200
				if fault == "original" || fault == "late original" && networkReads == 2 {
					body = `{"items":[{"id":"2001","name":"ctrldb-example-network"}]}`
				}
				if fault == "replacement" {
					body = `{"items":[{"id":"2999","name":"ctrldb-example-network"}]}`
				}
				if fault == "late denied" && networkReads == 2 {
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					status = 403
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			got, err := c.observeOriginalNetworkDeletion(context.Background(), submission, "123456789", "ctrldb-example-network", "7001", "default-route-example", until, time.Millisecond)
			var want bytes.Buffer
			if json.Indent(&want, done, "", "  ") != nil {
				t.Fatal("fixture")
			}
			want.WriteByte('\n')
			if !bytes.Equal(got.operation, want.Bytes()) {
				t.Fatal("completed original operation lost")
			}
			if fault == "none" {
				if err != nil || got.observedAt.IsZero() || networkReads != 2 || string(got.networkInventory[0]) != "[]\n" || string(got.networkInventory[1]) != "[]\n" {
					t.Fatal("fresh network readback missing", err, networkReads)
				}
			} else if err == nil || !got.observedAt.IsZero() {
				t.Fatal("unsafe cleanup verified")
			}
			for _, call := range commandLog(t, sdk) {
				if (strings.Contains(call, "compute routes list") || strings.Contains(call, "compute networks list")) || strings.Contains(call, " delete ") || strings.Contains(call, " create ") {
					t.Fatal("legacy fallback or mutation")
				}
			}
		})
	}
}
