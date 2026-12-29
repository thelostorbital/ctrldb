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

func googleFirewallItem(name string) string {
	return `{"direction":"INGRESS","name":"` + name + `","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/firewalls/` + name + `"}`
}

func firewallPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "compute.googleapis.com" || request.URL.Path != "/compute/v1/projects/example-project/global/firewalls" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/compute/v1/projects/example-project/global/firewalls" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleFirewallsProjection || request.URL.Query().Get("maxResults") != "500" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect firewall request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected firewall retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleFirewallsPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := firewallPagesFixture(t, reader, []string{`{"items":[` + googleFirewallItem("first-firewall") + `],"nextPageToken":"next"}`, `{"items":[` + googleFirewallItem("second-firewall") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "compute.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	proofs, got, err := c.readFirewalls(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || len(proofs) != 2 || *calls != 2 {
		t.Fatal("incomplete firewalls", err)
	}
	if got[0].Kind != observation.ResourceFirewall || got[0].Name != "first-firewall" || got[0].Location != "global" || got[0].ProviderID != "https://www.googleapis.com/compute/v1/projects/example-project/global/firewalls/first-firewall" {
		t.Fatal("firewall identity changed", got)
	}
}

func TestGoogleFirewallsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleFirewallItem("first-firewall")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"null disabled", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"disabled":null}]}`}, nil},
		{"null allowed", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"allowed":[null]}]}`}, nil},
		{"null ports", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"allowed":[{"IPProtocol":"tcp","ports":null}]}]}`}, nil},
		{"unknown direction", []string{`{"items":[` + strings.Replace(item, "INGRESS", "UNKNOWN", 1) + `]}`}, nil},
		{"unknown nested", []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"allowed":[{"IPProtocol":"tcp","extra":true}]}]}`}, nil},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate firewall", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"foreign", []string{`{"items":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"missing name", []string{`{"items":[{"selfLink":"projects/example-project/global/firewalls/first-firewall"}]}`}, nil},
		{"mismatched name", []string{`{"items":[` + strings.Replace(item, `"name":"first-firewall"`, `"name":"other-firewall"`, 1) + `]}`}, nil},
		{"wrong collection", []string{`{"items":[` + strings.ReplaceAll(item, "/firewalls/", "/instances/") + `]}`}, nil},
		{"foreign host", []string{`{"items":[` + strings.ReplaceAll(item, "www.googleapis.com", "other.invalid") + `]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := firewallPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.firewalls(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid firewall list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleFirewallsEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := firewallPagesFixture(t, reader, []string{`{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"next"}`, `{}`, `{"items":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleFirewalls(ctx, target)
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

func TestGoogleFirewallsDeadlineAndIdentity(t *testing.T) {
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
			raw, err := c.googleFirewalls(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop firewall observation", err, calls)
			}
		})
	}
}

func TestGoogleFirewallsInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).firewalls(ctx, target)
	var values []firewallWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official firewall compatibility failed")
	}
}

func TestGoogleFirewallsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "compute.googleapis.com" || req.URL.Query().Get("fields") != googleFirewallsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad firewall HTTPS request")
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
				_, _ = io.WriteString(w, `{"items":[`+googleFirewallItem("first-firewall")+`]}`)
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
			raw, err := reader.firewalls(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS firewall read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted firewall evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("firewall HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleFirewallsCapabilityAndAggregateBound(t *testing.T) {
	for _, url := range []string{"https://compute.googleapis.com/compute/v1/projects/foreign-project/global/firewalls", "https://other.invalid/compute/v1/projects/example-project/global/firewalls", "http://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls/us-central1"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleFirewallsHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe firewall capability dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url+"?maxResults=500", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe firewall request accepted")
			}
		}
	}
	calls := 0
	transport := &googleFirewallsHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls?maxResults=500", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded firewall page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("firewall aggregate byte bound reset")
	}
}

func TestGoogleFirewallsPreserveRuleSemantics(t *testing.T) {
	for _, disabled := range []string{"", `,"disabled":false`, `,"disabled":true`} {
		t.Run(disabled, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			item := strings.TrimSuffix(googleFirewallItem("example-rule"), "}") + disabled + `,"sourceRanges":["0.0.0.0/0","2001:db8::/32"],"allowed":[{"IPProtocol":"tcp","ports":["22","27017-27019"]},{"IPProtocol":"17"},{"IPProtocol":"all"}]}`
			firewallPagesFixture(t, reader, []string{`{"items":[` + item + `]}`}, nil)
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
			proofs, resources, err := c.readFirewalls(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if err != nil || len(proofs) != 1 || len(resources) != 1 {
				t.Fatal("firewall mapping failed", err)
			}
			rule := proofs[0]
			if rule.Disabled != (disabled == `,"disabled":true`) || rule.Direction != "INGRESS" || len(rule.SourceRanges) != 2 || rule.SourceRanges[1] != "2001:db8::/32" || len(rule.Allowed) != 3 || rule.Allowed[0].Name != "tcp" || len(rule.Allowed[0].Ports) != 2 || rule.Allowed[0].Ports[1] != "27017-27019" || rule.Allowed[1].Name != "17" || len(rule.Allowed[1].Ports) != 0 || rule.Allowed[2].Name != "all" {
				t.Fatal("firewall semantics changed")
			}
		})
	}
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	firewallPagesFixture(t, reader, []string{`{"items":[` + strings.Replace(googleFirewallItem("egress-deny"), "INGRESS", "EGRESS", 1) + `]}`}, nil)
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	proofs, _, err := c.readFirewalls(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(proofs) != 1 || proofs[0].Direction != "EGRESS" || len(proofs[0].Allowed) != 0 || len(proofs[0].SourceRanges) != 0 {
		t.Fatal("empty allow/egress semantics changed", err)
	}
}
