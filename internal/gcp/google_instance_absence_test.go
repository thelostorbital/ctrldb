// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstanceAbsence(t *testing.T) {
	for _, fault := range []string{"none", "legacy", "pages", "existing", "late existing", "late denied", "denied", "absent", "quota", "transient", "malformed", "null", "null items", "duplicate", "wrong projection", "warning", "cycle", "oversized", "canceled", "deadline", "project", "name", "pending", "late pending", "pending denied", "pending malformed"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			now := c.clock()
			c.clock = func() time.Time { return now }
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			name := "example-instance"
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "name" {
				name = "../foreign"
			}
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			if fault == "legacy" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_instances_list", `[]`, `[]`)
			}
			scriptResponseSequence(t, sdk, "compute_operations_list", `[]`, `[]`)
			switch fault {
			case "pending":
				scriptResponseSequence(t, sdk, "compute_operations_list", `[{"id":"1","status":"RUNNING"}]`)
			case "late pending":
				scriptResponseSequence(t, sdk, "compute_operations_list", `[]`, `[{"id":"1","status":"RUNNING"}]`)
			case "pending denied":
				scriptResponse(t, sdk, "compute_operations_list.1", "sensitive detail", 23)
			case "pending malformed":
				scriptResponseSequence(t, sdk, "compute_operations_list", `{`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, pending, base := 0, 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/operations") {
					pending++
					q := req.URL.Query()
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations" || q.Get("filter") != googleTargetPendingFilter("projects/example-project/zones/us-central1-a/instances/"+name) || q.Get("fields") != "items(id,status),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" || q.Get("filter") != googleInstanceAbsenceFilter(name) || q.Get("fields") != googleInstanceInventoryProjection || q.Get("includeAllScopes") != "true" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
					raw = strings.ReplaceAll(instanceInventoryPage(instanceInventoryItem("18446744073709551615", "prefix-example-instance-suffix"), ""), "us-central1-a", "europe-west1-b")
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
				err = c.requireInstanceAbsence(ctx, common, name)
				if err != nil {
					break
				}
			}
			success := fault == "none" || fault == "legacy" || fault == "pages"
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
			case "legacy":
				wantCalls, wantPending = 0, 2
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
			observedPending := pending
			if fault == "legacy" {
				observedPending = strings.Count(commands, "compute operations list")
			}
			if calls != wantCalls || observedPending != wantPending {
				t.Fatal("retry or work after failed absence", calls, wantCalls, commands)
			}
			if fault == "legacy" {
				if strings.Count(commands, "compute instances list") != 2 || !strings.Contains(commands, "--format=json(id,name,zone)") {
					t.Fatal("legacy projection/freshness")
				}
			} else if strings.Contains(commands, "compute ") {
				t.Fatal("legacy fallback")
			}
			if fault == "legacy" && wantPending > 0 && !strings.Contains(commands, "--filter=targetLink=https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/example-instance AND status!=DONE") {
				t.Fatal("pending operation scope changed")
			}
			for _, command := range providerCommandLog(t, sdk) {
				if strings.Contains(command, "compute ") && !strings.Contains(command, " list ") {
					t.Fatal("absence gained mutation capability")
				}
			}
		})
	}
}

func TestGoogleInstanceAbsenceCache(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive detail"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, instanceInventoryPage(instanceInventoryItem("18446744073709551615", "example-instance"), ""), 200), nil
	})
	check := func(ctx context.Context, name string, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readInstanceAbsence(ctx, common, name)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil {
			assertGoogleInstanceAbsenceRecord(t, raw)
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, "example-instance", 1, false)
	raw[0] = 'x'
	check(ctx, "example-instance", 1, false)
	noteProviderMutation("lock")
	check(ctx, "example-instance", 1, false)
	noteProviderMutation("project")
	check(ctx, "example-instance", 2, false)
	check(withFreshReads(ctx), "example-instance", 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, "example-instance", 4, false)
	check(ctx, "another-instance", 5, false)
	fail = true
	check(withFreshReads(ctx), "another-instance", 6, true)
	check(ctx, "another-instance", 7, true)
	fail = false
	check(ctx, "another-instance", 8, false)
	for _, field := range []string{"account", "project", "number"} {
		original := common
		switch field {
		case "account":
			common.account = "foreign@example.com"
		case "project":
			common.project = "foreign-project"
		case "number":
			common.projectNumber = "987654321"
		}
		check(ctx, "another-instance", 8, true)
		common = original
	}
}

func TestGoogleInstanceAbsenceAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "expired", "timeout zero", "timeout large", "account", "project", "number", "name"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx := context.Background()
			name := "example-instance"
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "timeout zero":
				c.commandTimeout = 0
			case "timeout large":
				c.commandTimeout = readTimeout + time.Second
			case "account":
				common.account = "invalid"
			case "project":
				common.project = "../foreign"
			case "number":
				common.projectNumber = "invalid"
			case "name":
				name = "../foreign"
			}
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			if raw, err := c.readInstanceAbsence(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func assertGoogleInstanceAbsenceRecord(t *testing.T, raw []byte) {
	t.Helper()
	var rows []instanceAbsenceWire
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].ID != "18446744073709551615" || rows[0].Name != "example-instance" || rows[0].Zone != instanceInventoryZone {
		t.Fatal("instance projection lost")
	}
}

func TestGoogleInstanceAbsenceNamedBoundary(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if req.URL.Query().Get("filter") != `name eq ".*\bexample\-instance\b.*"` {
			t.Fatal("wrong name filter")
		}
		return inheritedRoleHTTPResponse(req, instanceInventoryPage(instanceInventoryItem("18446744073709551615", "example-instance"), ""), 200), nil
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	raw, err := c.readInstanceAbsence(context.Background(), common, "example-instance")
	if err != nil || calls != 1 {
		t.Fatal(err)
	}
	assertGoogleInstanceAbsenceRecord(t, raw)
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	if _, err := r.selectedInstanceInventory(context.Background(), target, "../foreign"); err == nil || calls != 1 {
		t.Fatal("invalid selector dispatched")
	}
}
