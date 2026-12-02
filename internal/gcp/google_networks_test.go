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
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func googleNetworkItem(name string) string {
	return `{"name":"` + name + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/` + name + `"}`
}

func networkPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "compute.googleapis.com" || request.URL.Path != "/compute/v1/projects/example-project/global/networks" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/compute/v1/projects/example-project/global/networks" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleNetworksProjection || request.URL.Query().Get("maxResults") != "500" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect network request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected network retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleNetworksPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := networkPagesFixture(t, reader, []string{`{"items":[` + googleNetworkItem("first-network") + `],"nextPageToken":"next"}`, `{"items":[` + googleNetworkItem("second-network") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readNetworks(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || *calls != 2 {
		t.Fatal("incomplete networks", err)
	}
	if got[0].Kind != observation.ResourceNetwork || got[0].Name != "first-network" || got[0].Location != "global" || got[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/first-network" {
		t.Fatal("network identity changed", got)
	}
}

func TestGoogleNetworksRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleNetworkItem("first-network")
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
		{"duplicate network", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"foreign", []string{`{"items":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"missing name", []string{`{"items":[{"selfLink":"projects/example-project/global/networks/first-network"}]}`}, nil},
		{"mismatched name", []string{`{"items":[` + strings.Replace(item, `"name":"first-network"`, `"name":"other-network"`, 1) + `]}`}, nil},
		{"wrong collection", []string{`{"items":[` + strings.ReplaceAll(item, "/networks/", "/instances/") + `]}`}, nil},
		{"foreign host", []string{`{"items":[` + strings.ReplaceAll(item, "www.googleapis.com", "other.invalid") + `]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := networkPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.networks(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid network list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleNetworksEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := networkPagesFixture(t, reader, []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"next"}`, `{}`, `{"items":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleNetworks(ctx, target)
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

func TestGoogleNetworksDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleNetworks(ctx, target)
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

func TestGoogleNetworksInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).networks(ctx, target)
	var values []namedGlobalWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official network compatibility failed")
	}
}

func TestGoogleNetworksHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleNetworksProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				_, _ = io.WriteString(w, `{"items":[`+googleNetworkItem("first-network")+`]}`)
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
			raw, err := reader.networks(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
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

func TestGoogleNetworksCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/global/networks", "https://other.invalid/compute/v1/projects/example-project/global/networks", "http://compute.googleapis.com/compute/v1/projects/example-project/global/networks", "https://compute.googleapis.com/compute/v1/projects/example-project/global/networks/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleNetworksHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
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
	transport := &googleNetworksHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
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

func TestGoogleNetworksPlannedAbsenceFreshPasses(t *testing.T) {
	withoutIdentityReuse(t)
	sourceClient, _, r, _ := publicBootSourceClient(t)
	source, err := sourceClient.ObservePublicBootSource(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	originalPlan := plannedSourceFixture(t, source)
	requests, err := originalPlan.NetworkRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var body struct{ Name string }
	if json.Unmarshal(requests[0].Body, &body) != nil || body.Name == "" {
		t.Fatal("invalid network fixture")
	}
	for _, fault := range []string{"none", "appears", "hidden collision", "hidden continuation", "denied second", "final identity drift", "expired", "zero plan", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			c.reuseIdentities()
			reader, counts := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			c.googleIdentity = reader
			pages := []string{`{}`, `{}`, `{}`}
			statuses := []int{200, 200, 200}
			if fault == "appears" {
				pages[2] = `{"items":[` + googleNetworkItem(body.Name) + `]}`
			}
			if fault == "hidden collision" {
				pages[2] = `{"Items":[` + googleNetworkItem(body.Name) + `]}`
			}
			if fault == "hidden continuation" {
				pages[2] = `{"items":[],"NextPageToken":"hidden"}`
			}
			if fault == "denied second" {
				statuses[2] = 403
			}
			calls := networkPagesFixture(t, reader, pages, statuses)
			base := reader.base
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response, err := base.RoundTrip(req)
				if err == nil && fault == "final identity drift" && req.URL.Host == "cloudresourcemanager.googleapis.com" && counts[2] == 5 {
					_ = response.Body.Close()
					response.Body = io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321")))
				}
				return response, err
			})
			// Prime the ordinary discovery cache: absence must not reuse this response.
			target := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			if _, err := c.googleNetworks(context.Background(), target); err != nil {
				t.Fatal(err)
			}
			plan := originalPlan
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "zero plan":
				plan = provision.Plan{}
			case "canceled":
				cancel()
			}
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedNetworkAbsence(ctx, plan)
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, fixedClock()) || *calls != 3 || counts[2] != 5 {
					t.Fatalf("absence did not use fresh reads: %v lists=%d identities=%d", err, *calls, counts[2])
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe absence accepted")
			}
			if fault == "appears" || fault == "hidden collision" || fault == "hidden continuation" || fault == "denied second" || fault == "final identity drift" {
				if *calls != 3 {
					t.Fatal("second fresh pass missing", *calls)
				}
			}
			if fault == "expired" || fault == "zero plan" || fault == "canceled" {
				if *calls != 1 || counts[2] != 1 || len(commandLog(t, sdk)) != before {
					t.Fatal("invalid gate dispatched")
				}
			}
			for _, call := range commandLog(t, sdk)[before:] {
				if strings.Contains(call, "networks list") || strings.HasPrefix(call, "projects describe ") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("legacy API or mutation dispatched")
				}
			}
		})
	}
}
