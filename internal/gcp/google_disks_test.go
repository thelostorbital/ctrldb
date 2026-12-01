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

func googleDiskItem(zone, name string) string {
	return `{"name":"` + name + `","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/` + zone + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/` + zone + `/disks/` + name + `"}`
}
func diskPage(items, token string) string {
	return `{"items":{"zones/us-central1-a":{"disks":[` + items + `]}},"nextPageToken":"` + token + `"}`
}
func diskPagesFixture(t *testing.T, r *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/disks" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("fields") != googleDisksProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Get("includeAllScopes") != "true" || req.URL.Query().Has("serviceProjectNumber") || req.URL.Query().Has("views") {
			t.Fatal("incorrect disk request")
		}
		if i >= len(pages) {
			t.Fatal("disk list retried or overran pages")
		}
		status := 200
		if i < len(statuses) {
			status = statuses[i]
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return calls
}

func TestGoogleDisksAllZonesAndIdentity(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := diskPagesFixture(t, reader, []string{diskPage(googleDiskItem("us-central1-a", "same-name"), "next"), `{"items":{"zones/us-central1-a":{"disks":[` + googleDiskItem("us-central1-a", "second-name") + `]},"zones/us-east1-b":{"disks":[` + googleDiskItem("us-east1-b", "same-name") + `]},"zones/asia-south1-c":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"zones/us-central1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}},"global":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	resources, err := c.readDisks(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
	if err != nil || len(resources) != 3 || *calls != 2 {
		t.Fatal("incomplete disk discovery", err)
	}
	if resources[0].Kind != observation.ResourceDisk || resources[0].Name != "same-name" || resources[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/same-name" || resources[1].Name != "second-name" || resources[2].Location != "us-east1-b" {
		t.Fatal("disk identity changed")
	}
}

func TestGoogleDisksRejectPartialAndAmbiguous(t *testing.T) {
	item := googleDiskItem("us-central1-a", "example-disk")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{diskPage(item, "next"), `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate disk", []string{diskPage(item, "next"), diskPage(item, "")}, nil},
		{"unreachable", []string{`{"unreachables":["zones/us-east1-b"]}`}, nil},
		{"scope partial", []string{`{"items":{"zones/us-central1-a":{"warning":{"code":"PARTIAL_SUCCESS"}}}}`}, nil},
		{"top partial", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory scope", []string{`{"items":{"zones/us-central1-a":{"disks":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"contradictory top", []string{strings.TrimSuffix(diskPage(item, ""), "}") + `,"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"wrong scope", []string{strings.Replace(diskPage(item, ""), `"zones/us-central1-a":`, `"zones/us-east1-b":`, 1)}, nil},
		{"global scope", []string{`{"items":{"global":{}}}`}, nil},
		{"unsafe zone component", []string{`{"items":{"zones/../other":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`}, nil},
		{"foreign project", []string{strings.ReplaceAll(diskPage(item, ""), "example-project", "foreign-project")}, nil},
		{"foreign host", []string{strings.ReplaceAll(diskPage(item, ""), "www.googleapis.com", "other.invalid")}, nil},
		{"wrong name", []string{diskPage(strings.Replace(item, `"name":"example-disk"`, `"name":"other-disk"`, 1), "")}, nil},
		{"null", []string{`null`}, nil}, {"null items", []string{`{"items":null}`}, nil},
		{"null scope", []string{`{"items":{"zones/us-central1-a":null}}`}, nil},
		{"null disk", []string{diskPage("null", "")}, nil},
		{"null unreachables", []string{`{"unreachables":null}`}, nil},
		{"duplicate scope", []string{`{"items":{"zones/us-central1-a":{},"zones/us-central1-a":{}}}`}, nil},
		{"duplicate field", []string{diskPage(strings.Replace(item, `"name":`, `"name":"other", "name":`, 1), "")}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"unknown scope field", []string{`{"items":{"zones/us-central1-a":{"extra":true}}}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := diskPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.disks(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatal("partial disk evidence accepted/retried", err, *calls)
			}
		})
	}
}

func TestGoogleDisksEmptyScopesAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := diskPagesFixture(t, reader, []string{`{"items":{"zones/us-central1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"next"}`, `{}`, `{"items":{}}`, `{"unreachables":[]}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleDisks(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatal("empty/reused disks incorrect", err, *calls)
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
func TestGoogleDisksDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleDisks(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop disk observation", err, calls)
			}
		})
	}
}

func TestGoogleDisksInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).disks(ctx, target)
	var values []namedEitherWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official disk compatibility failed")
	}
}

func TestGoogleDisksHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleDisksProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad disk HTTPS request")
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
				_, _ = io.WriteString(w, diskPage(googleDiskItem("us-central1-a", "example-disk"), ""))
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
			raw, err := reader.disks(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS disk read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted disk evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("disk HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleDisksCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/aggregated/disks", "https://other.invalid/compute/v1/projects/example-project/aggregated/disks", "http://compute.googleapis.com/compute/v1/projects/example-project/aggregated/disks", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/disks/us-central1-a"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleDisksHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe disk capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500&includeAllScopes=true", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe disk request accepted")
			}
		}
	}
	calls := 0
	transport := &googleDisksHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/disks?maxResults=500&includeAllScopes=true", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded disk page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("disk aggregate byte bound reset")
	}
}

func TestGoogleDisksCanonicalRoundTrip(t *testing.T) {
	raw := diskPage(googleDiskItem("us-central1-a", "example-disk"), "")
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	diskPagesFixture(t, reader, []string{raw}, nil)
	got, err := reader.disks(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
	var values []namedEitherWire
	if err != nil || json.Unmarshal(got, &values) != nil || len(values) != 1 {
		t.Fatal("canonical wire lost", err)
	}
	// The original disk wire fields remain available to the unchanged parser.
	if values[0].Name != "example-disk" || values[0].Zone != "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a" {
		t.Fatal("canonical wire changed")
	}
}

func googleRegionalDiskItem(region, name string) string {
	return `{"name":"` + name + `","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/` + region + `/disks/` + name + `"}`
}
func TestGoogleDisksRegionalAndZonalIdentity(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	diskPagesFixture(t, r, []string{`{"items":{"regions/us-central1":{"disks":[` + googleRegionalDiskItem("us-central1", "same-name") + `]},"zones/us-central1-a":{"disks":[` + googleDiskItem("us-central1-a", "same-name") + `]}}}`}, nil)
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readDisks(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || got[0].Location != "us-central1" || got[1].Location != "us-central1-a" || got[0].ProviderID == got[1].ProviderID {
		t.Fatal("disk locations conflated", err)
	}
}
func TestGoogleDisksRejectAmbiguousLocations(t *testing.T) {
	zonal := googleDiskItem("us-central1-a", "example-disk")
	regional := googleRegionalDiskItem("us-central1", "example-disk")
	for _, raw := range []string{
		diskPage(strings.TrimSuffix(zonal, "}")+`,"region":"projects/example-project/regions/us-central1"}`, ""),
		diskPage(`{"name":"example-disk","selfLink":"projects/example-project/zones/us-central1-a/disks/example-disk"}`, ""),
		diskPage(regional, ""),
		`{"items":{"regions/us-central1":{"disks":[` + zonal + `]}}}`,
		`{"items":{"global":{"disks":[` + regional + `]}}}`,
		`{"items":{"regions/us-central1":{"disks":[` + strings.Replace(regional, "/regions/us-central1/disks/", "/zones/us-central1-a/disks/", 1) + `]}}}`,
	} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		diskPagesFixture(t, r, []string{raw}, nil)
		if result, err := r.disks(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}); err == nil || len(result) != 0 {
			t.Fatal("ambiguous disk accepted")
		}
	}
}
