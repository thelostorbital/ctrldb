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
)

func googleMachineItem(name string) string {
	return `{"name":"` + name + `","zone":"us-central1-a","guestCpus":2,"memoryMb":8192,"isSharedCpu":false,"selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/` + name + `"}`
}

func machinePagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "compute.googleapis.com" || request.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/machineTypes" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/machineTypes" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleMachineTypesProjection || request.URL.Query().Get("maxResults") != "500" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect machine-type request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected machine-type retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleMachineTypesPreserveShapeAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	old := strings.TrimSuffix(googleMachineItem("legacy-small"), "}") + `,"deprecated":{"state":"DEPRECATED"}}`
	shared := strings.ReplaceAll(googleMachineItem("e2-small"), `"isSharedCpu":false`, `"isSharedCpu":true`)
	calls := machinePagesFixture(t, reader, []string{`{"items":[` + googleMachineItem("e2-standard-2") + `],"nextPageToken":"next"}`, `{"items":[` + shared + `,` + old + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost machine pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readMachineTypes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
	if err != nil || len(got) != 3 || got[0].GuestCPUs != 2 || got[0].MemoryMiB != 8192 || got[0].SharedCPU || !got[1].SharedCPU || !got[2].Deprecated || *calls != 2 {
		t.Fatalf("machine shape changed: %v %v", got, err)
	}
	if got[0].Zone != "us-central1-a" || got[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2" {
		t.Fatal("canonical provider ID changed")
	}
}

func TestGoogleMachineTypesRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleMachineItem("e2-standard-2")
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
		{"duplicate machine", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"foreign", []string{`{"items":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"foreign zone", []string{`{"items":[` + strings.ReplaceAll(item, "us-central1-a", "us-east1-b") + `]}`}, nil},
		{"missing zone", []string{`{"items":[` + strings.ReplaceAll(item, `"zone":"us-central1-a",`, ``) + `]}`}, nil},
		{"foreign host", []string{`{"items":[` + strings.ReplaceAll(item, "www.googleapis.com", "other.invalid") + `]}`}, nil},
		{"missing cpu", []string{`{"items":[` + strings.ReplaceAll(item, `"guestCpus":2,`, ``) + `]}`}, nil},
		{"negative cpu", []string{`{"items":[` + strings.ReplaceAll(item, `"guestCpus":2`, `"guestCpus":-1`) + `]}`}, nil},
		{"overflow cpu", []string{`{"items":[` + strings.ReplaceAll(item, `"guestCpus":2`, `"guestCpus":2147483648`) + `]}`}, nil},
		{"missing memory", []string{`{"items":[` + strings.ReplaceAll(item, `"memoryMb":8192,`, ``) + `]}`}, nil},
		{"fraction memory", []string{`{"items":[` + strings.ReplaceAll(item, `"memoryMb":8192`, `"memoryMb":1.5`) + `]}`}, nil},
		{"wrong shared type", []string{`{"items":[` + strings.ReplaceAll(item, `"isSharedCpu":false`, `"isSharedCpu":"false"`) + `]}`}, nil},
		{"bad deprecation", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"deprecated":{"state":"UNKNOWN"}}]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := machinePagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.machineTypes(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, "us-central1-a")
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid machine-type list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleMachineTypesEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := machinePagesFixture(t, reader, []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"next"}`, `{}`, `{"items":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleMachineTypes(ctx, target)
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

func TestGoogleMachineTypesDeadlineAndIdentity(t *testing.T) {
	for _, mode := range []string{"identity", "number", "zone", "deadline", "canceled"} {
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
			target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			if mode == "zone" {
				target.zone = "../foreign"
			}
			if mode == "number" {
				target.projectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			start := time.Now()
			raw, err := c.googleMachineTypes(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop machine-type observation", err, calls)
			}
		})
	}
}

func TestGoogleMachineTypesInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.Account == "" || target.Project == "" || target.ProjectNumber == "" || os.Getenv("CTRLDB_TEST_GOOGLE_ZONE") == "" {
		t.Fatal("explicit live identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := newGoogleIdentityReader(filename).machineTypes(ctx, target, os.Getenv("CTRLDB_TEST_GOOGLE_ZONE"))
	var values []machineWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || len(values) == 0 {
		t.Fatal("official machine-type compatibility failed")
	}
}

func TestGoogleMachineTypesHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleMachineTypesProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad machine-type HTTPS request")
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
				_, _ = io.WriteString(w, `{"items":[`+googleMachineItem("e2-standard-2")+`]}`)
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
			raw, err := reader.machineTypes(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, "us-central1-a")
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS machine-type read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted machine-type evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("machine-type HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleMachineTypesCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/zones/us-central1-a/machineTypes", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b/machineTypes", "https://other.invalid/compute/v1/projects/example-project/zones/us-central1-a/machineTypes", "http://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleMachineTypesHTTP{project: "example-project", zone: "us-central1-a", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe machine-type capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe machine-type request accepted")
			}
		}
	}
	calls := 0
	transport := &googleMachineTypesHTTP{project: "example-project", zone: "us-central1-a", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes?maxResults=500", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded machine-type page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("machine-type aggregate byte bound reset")
	}
}

func TestGoogleMachineTypesCacheSeparatesZones(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := reader.base
	calls := 0
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		zone := "us-central1-a"
		if calls == 2 {
			zone = "us-east1-b"
		}
		if req.URL.Path != "/compute/v1/projects/example-project/zones/"+zone+"/machineTypes" {
			t.Fatal("cached another zone's evidence")
		}
		raw := `{"items":[` + strings.ReplaceAll(googleMachineItem("e2-standard-2"), "us-central1-a", zone) + `]}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	for _, zone := range []string{"us-central1-a", "us-east1-b", "us-central1-a"} {
		target.zone = zone
		got, err := c.readMachineTypes(context.Background(), target)
		if err != nil || len(got) != 1 || got[0].Zone != zone {
			t.Fatal("incorrect zonal cache", err)
		}
	}
	if calls != 2 {
		t.Fatal("incorrect zonal reuse", calls)
	}
}

func TestGoogleMachineTypesProviderRepresentations(t *testing.T) {
	item := googleMachineItem("e2-standard-2")
	for name, raw := range map[string]string{
		"short zone":           item,
		"full zone":            strings.Replace(item, `"zone":"us-central1-a"`, `"zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"`, 1),
		"default shared false": strings.Replace(item, `"isSharedCpu":false,`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			machinePagesFixture(t, reader, []string{`{"items":[` + raw + `]}`}, nil)
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
			got, err := c.readMachineTypes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", zone: "us-central1-a"})
			if err != nil || len(got) != 1 || got[0].Zone != "us-central1-a" || got[0].SharedCPU {
				t.Fatal("provider shape lost", err)
			}
		})
	}
	transport := &googleMachineTypesHTTP{project: "example-project", zone: "us-central1-a", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("mutation dispatched"); return nil, nil })}
	req, _ := http.NewRequest("POST", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes?maxResults=500", nil)
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("mutation capability accepted")
	}
}
