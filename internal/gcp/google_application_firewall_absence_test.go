// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleApplicationFirewallAbsence(t *testing.T) {
	body, _, _ := applicationFirewallFixture(t)
	for _, fault := range []string{"none", "legacy", "pages", "existing", "late existing", "empty row", "denied", "quota", "transient", "late denied", "cycle", "malformed", "null", "null items", "unknown", "duplicate", "wrong projection", "warning", "oversized", "canceled", "deadline", "project", "name", "identity", "timeout bound", "pre-canceled"} {
		t.Run(fault, func(t *testing.T) {
			m := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if fault == "identity" {
				common.account = "foreign@example.com"
			}
			if fault == "timeout bound" {
				c.commandTimeout = readTimeout + time.Second
			}
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "legacy" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_firewall-rules_list", `[]`)
			}
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "pre-canceled" {
				cancel()
			}
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls" || q.Get("filter") != googleNamedFirewallsFilter(body.Name) || q.Get("fields") != "items(id,name),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("absence request scope")
				}
				if calls > 2 || (calls == 2 && q.Get("pageToken") != "next") {
					t.Fatal("pagination/retry changed")
				}
				raw, status := `{}`, 200
				switch fault {
				case "pages", "late existing", "late denied":
					if calls == 1 {
						raw = `{"nextPageToken":"next"}`
					} else if fault == "late existing" {
						raw = `{"items":[{"name":"prefix-rule-suffix","id":"18446744073709551615"}]}`
					} else if fault == "late denied" {
						status = 403
					}
				case "existing":
					raw = `{"items":[{"name":"existing-rule","id":"1"}]}`
				case "empty row":
					raw = `{"items":[{}]}`
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "cycle":
					raw = `{"nextPageToken":"next"}`
				case "malformed":
					raw = `{`
				case "null":
					raw = `null`
				case "null items":
					raw = `{"items":null}`
				case "unknown":
					raw = `{"unknown":true}`
				case "duplicate":
					raw = `{"items":[],"items":[]}`
				case "wrong projection":
					raw = `{"items":[{"network":"foreign"}]}`
				case "warning":
					raw = `{"warning":{"code":"UNREACHABLE"}}`
				case "oversized":
					raw = strings.Repeat("x", int(readStdoutLimit)+1)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if status != 200 {
					raw = `{"error":{"message":"sensitive detail"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			ops := m.ops()
			ops.absence = func(name string) ([]byte, error) {
				m.log = append(m.log, "read:firewall-rules:list")
				if fault == "name" {
					name = "../foreign"
				}
				return c.readApplicationFirewallAbsence(ctx, common, name)
			}
			got, err := installApplicationFirewall(ctx, ops, body, "example-project")
			success := fault == "none" || fault == "legacy" || fault == "pages"
			if success {
				baseline := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
				want, e := installApplicationFirewall(context.Background(), baseline.ops(), body, "example-project")
				if err != nil || e != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("firewall result changed", err, e)
				}
			} else if err == nil || !reflect.DeepEqual(got, DeploymentApplicationFirewall{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe absence", err)
			}
			wantCalls := 1
			switch fault {
			case "legacy", "project", "name", "identity", "timeout bound", "pre-canceled":
				wantCalls = 0
			case "pages", "late existing", "late denied", "cycle":
				wantCalls = 2
			}
			if calls != wantCalls {
				t.Fatal("absence dispatch count", calls, wantCalls)
			}
			log := strings.Join(m.log, ",")
			if success {
				if strings.Count(log, "insert") != 1 || strings.Count(log, "read:firewall-rules:describe") != 2 {
					t.Fatal("success ordering", log)
				}
			} else if log != "read:firewall-rules:list" {
				t.Fatal("absence failure allowed subsequent effects", log)
			}
			commands := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(commands, "firewall-rules list") != 1 || !strings.Contains(commands, "--format=json(id,name)") {
					t.Fatal("legacy scope")
				}
			} else if strings.Contains(commands, "compute ") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleApplicationFirewallAbsenceFresh(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, _ := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		raw := `{}`
		if calls == 2 {
			raw = `{"items":[{"id":"18446744073709551615","name":"example-firewall"}]}`
		}
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	})
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	first, e1 := c.readApplicationFirewallAbsence(context.Background(), common, "example-firewall")
	second, e2 := c.readApplicationFirewallAbsence(context.Background(), common, "example-firewall")
	if e1 != nil || e2 != nil || calls != 2 || string(first) != `[]` || string(second) != `[{"id":"18446744073709551615","name":"example-firewall"}]` {
		t.Fatal("absence reused or normalized IDs", e1, e2)
	}
}

func TestGoogleApplicationFirewallAbsenceCapability(t *testing.T) {
	for _, fault := range []string{"method", "path", "host", "filter", "query", "invalid mode", "body", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			tr := &googleNamedFirewallsHTTP{project: "example-project", name: "example-firewall", kind: googleNamedFirewallApplicationAbsence, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("broader request dispatched"); return nil, nil })}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls", nil)
			q := req.URL.Query()
			q.Set("filter", googleNamedFirewallsFilter(tr.name))
			q.Set("maxResults", "500")
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "path":
				req.URL.Path += "/foreign"
			case "host":
				req.URL.Host = "foreign.example"
			case "filter":
				q.Set("filter", "name eq .*")
			case "query":
				q.Set("fields", "*")
			case "invalid mode":
				tr.kind = googleNamedFirewallKind(255)
			case "body":
				req.Body = http.NoBody
				req, _ = http.NewRequestWithContext(ctx, "GET", req.URL.String(), strings.NewReader("body"))
			case "canceled":
				cancel()
			}
			req.URL.RawQuery = q.Encode()
			if _, err := tr.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
	r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	if raw, err := r.namedFirewalls(context.Background(), googleNamedFirewallTarget{Identity: googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, Name: "example-firewall", Kind: googleNamedFirewallKind(255)}); err == nil || len(raw) != 0 || *calls != [3]int{} {
		t.Fatal("invalid mode reached identity provider")
	}
}
