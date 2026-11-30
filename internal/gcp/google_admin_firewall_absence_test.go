// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleAdministrativeFirewallAbsence(t *testing.T) {
	for _, fault := range []string{"none", "pages", "existing", "late existing", "late denied", "denied", "absent", "quota", "transient", "malformed", "null", "null items", "duplicate", "wrong projection", "warning", "cycle", "oversized", "canceled", "deadline", "project", "name", "pending", "late pending", "pending denied", "pending malformed"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			now := c.clock()
			c.clock = func() time.Time { return now }
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			name := "example-firewall"
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "name" {
				name = "../foreign"
			}
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, pending, base := 0, 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/global/operations") {
					pending++
					q := req.URL.Query()
					if req.Method != "GET" || q.Get("filter") != googleTargetPendingFilter("projects/example-project/global/firewalls/"+name) || q.Get("fields") != "items(id,status),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("pending scope")
					}
					status, raw := 200, `{}`
					switch fault {
					case "pending":
						raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
					case "late pending":
						if pending == 2 {
							raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
						}
					case "pending denied":
						status, raw = 403, `{"error":{"message":"sensitive detail"}}`
					case "pending malformed":
						raw = `{`
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls" || q.Get("filter") != googleNamedFirewallsFilter(name) || q.Get("fields") != "items(id,name,selfLink),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("administrative absence scope")
				}
				priorPending := calls - 1
				if fault == "pages" {
					priorPending = (calls - 1) / 2
				}
				if fault == "cycle" {
					priorPending = 0
				}
				if pending != priorPending {
					t.Fatal("resource/pending pass order")
				}
				status, raw := 200, `{}`
				switch fault {
				case "pages":
					if calls%2 == 1 {
						raw = `{"nextPageToken":"next"}`
					} else if q.Get("pageToken") != "next" {
						t.Fatal("page token")
					}
				case "existing":
					raw = `{"items":[{"id":"18446744073709551615","name":"prefix-example-firewall-suffix","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/firewalls/prefix-example-firewall-suffix"}]}`
				case "late existing":
					if calls == 2 {
						raw = `{"items":[{}]}`
					}
				case "late denied":
					if calls == 2 {
						status = 403
					}
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "malformed":
					raw = `{`
				case "null":
					raw = `null`
				case "null items":
					raw = `{"items":null}`
				case "duplicate":
					raw = `{"items":[],"items":[]}`
				case "wrong projection":
					raw = `{"items":[{"network":"foreign"}]}`
				case "warning":
					raw = `{"warning":{"code":"UNREACHABLE"}}`
				case "cycle":
					raw = `{"nextPageToken":"next"}`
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
			var err error
			for pass := 0; pass < 2; pass++ {
				if pass > 0 {
					now = now.Add(readDedupWindow + time.Millisecond)
				}
				err = c.requireAdministrativeFirewallAbsence(ctx, common, name)
				if err != nil {
					break
				}
			}
			success := fault == "none" || fault == "pages"
			if success && err != nil || !success && err == nil {
				t.Fatal("incorrect absence decision", err)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatal("provider detail leaked")
			}
			wantCalls, wantPending := 1, 0
			switch fault {
			case "none":
				wantCalls, wantPending = 2, 2
			case "pages":
				wantCalls, wantPending = 4, 2
			case "late existing", "late denied":
				wantCalls, wantPending = 2, 1
			case "cycle":
				wantCalls = 2
			case "project", "name":
				wantCalls = 0
			case "pending", "pending denied", "pending malformed":
				wantPending = 1
			case "late pending":
				wantCalls, wantPending = 2, 2
			}
			commands := strings.Join(providerCommandLog(t, sdk), "\n")
			if calls != wantCalls || pending != wantPending {
				t.Fatal("retry or work after failed absence", calls, wantCalls, commands)
			}
			if strings.Contains(commands, "compute ") {
				t.Fatal("process fallback")
			}
			for _, command := range providerCommandLog(t, sdk) {
				if strings.Contains(command, "compute ") && !strings.Contains(command, " list ") {
					t.Fatal("absence gained mutation capability")
				}
			}
		})
	}
}

func TestGoogleAdministrativeFirewallAbsenceProjection(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{"name":"example-firewall","id":"18446744073709551615","selfLink":"example-link"}]}`, 200), nil
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	raw, err := c.readAdministrativeFirewallAbsence(context.Background(), common, "example-firewall")
	if err != nil || string(raw) != `[{"id":"18446744073709551615","name":"example-firewall","selfLink":"example-link"}]` {
		t.Fatal("projection lost identity", err)
	}
	if raw, err := c.readApplicationFirewallAbsence(context.Background(), common, "example-firewall"); err == nil || len(raw) != 0 {
		t.Fatal("application projection broadened")
	}
	for _, kind := range []googleNamedFirewallKind{googleNamedFirewallObservation, googleNamedFirewallKind(255)} {
		if raw, err := c.readFirewallAbsenceProjection(context.Background(), common, "example-firewall", kind); err == nil || len(raw) != 0 {
			t.Fatal("invalid absence mode")
		}
	}
}

// The resource list is fresh; pending-operation reads retain the original
// short duplicate window.
func TestGoogleAdministrativeFirewallPendingReuseWindow(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	now := c.clock()
	c.clock = func() time.Time { return now }
	base, calls, pending := r.base, 0, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		if strings.HasSuffix(req.URL.Path, "/global/operations") {
			pending++
			raw := `{}`
			if pending == 2 {
				raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
			}
			return inheritedRoleHTTPResponse(req, raw, 200), nil
		}
		calls++
		return inheritedRoleHTTPResponse(req, `{}`, 200), nil
	})
	scriptResponseSequence(t, sdk, "compute_operations_list", `[]`, `[{"id":"1","status":"RUNNING"}]`)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	for range 2 {
		if err := c.requireAdministrativeFirewallAbsence(context.Background(), common, "example-firewall"); err != nil {
			t.Fatal("unchanged duplicate window", err)
		}
	}
	if calls != 2 || pending != 1 {
		t.Fatal("resource freshness or pending reuse changed")
	}
	now = now.Add(readDedupWindow + time.Millisecond)
	if err := c.requireAdministrativeFirewallAbsence(context.Background(), common, "example-firewall"); err == nil {
		t.Fatal("pending result reused after window")
	}
	if calls != 3 || pending != 2 {
		t.Fatal("expiry dispatch count")
	}
}
