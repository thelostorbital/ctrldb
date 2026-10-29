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

func TestGoogleInstancePendingCache(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive detail"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{"id":"18446744073709551615","status":"RUNNING"}]}`, 200), nil
	})
	zone := "us-central1-a"
	check := func(ctx context.Context, name string, want int, wantError bool) []byte {
		t.Helper()
		common.zone = zone
		raw, err := c.readInstancePending(ctx, common, name)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != `[{"id":"18446744073709551615","status":"RUNNING"}]` {
			t.Fatal("canonical projection")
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
	zone = "europe-west1-b"
	check(ctx, "another-instance", 9, false)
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
		check(ctx, "another-instance", 9, true)
		common = original
	}
}

func TestGoogleInstancePendingAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "expired", "timeout zero", "timeout large", "account", "project", "number", "name", "zone"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			ctx := context.Background()
			name := "example-instance"
			zone := "us-central1-a"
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
			case "zone":
				zone = "../foreign"
			}
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			common.zone = zone
			if raw, err := c.readInstancePending(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func TestGoogleInstancePendingPagesAndScope(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		q := req.URL.Query()
		want := `(targetLink eq ".*\bhttps://www\.googleapis\.com/compute/v1/projects/example\-project/zones/us\-central1\-a/instances/example\-instance\b.*")(status ne DONE)`
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations" || q.Get("filter") != want || q.Get("fields") != googleTargetPendingOperationsProjection || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("zonal pending scope")
		}
		if calls == 1 {
			return inheritedRoleHTTPResponse(req, `{"nextPageToken":"next"}`, 200), nil
		}
		if calls != 2 || q.Get("pageToken") != "next" {
			t.Fatal("pagination/retry")
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{"id":"18446744073709551615","status":"RUNNING"}]}`, 200), nil
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	raw, err := c.readInstancePending(context.Background(), common, "example-instance")
	if err != nil || calls != 2 || string(raw) != `[{"id":"18446744073709551615","status":"RUNNING"}]` {
		t.Fatal("late blocking evidence", err)
	}
	for _, resource := range []string{"projects/example-project/global/instances/example-instance", "projects/example-project/zones/europe-west1-b/instances/example-instance", "projects/foreign-project/zones/us-central1-a/instances/example-instance", "projects/example-project/zones/us-central1-a/instances/example-instance/extra"} {
		if validGooglePendingTarget(common.project, googleOperationScope{kind: "zones", location: "us-central1-a"}, resource) {
			t.Fatal("invalid target accepted")
		}
	}
}

func TestGoogleInstancePendingOrderedReuse(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	now := c.clock()
	c.clock = func() time.Time { return now }
	base, resources, pending := r.base, 0, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		raw := `{}`
		if strings.HasSuffix(req.URL.Path, "/operations") {
			pending++
			if pending == 2 {
				raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
			}
		} else {
			resources++
		}
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	})
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	for range 2 {
		if err := c.requireInstanceAbsence(context.Background(), common, "example-instance"); err != nil {
			t.Fatal(err)
		}
	}
	if resources != 1 || pending != 1 {
		t.Fatal("duplicate window changed")
	}
	now = now.Add(readDedupWindow)
	if err := c.requireInstanceAbsence(context.Background(), common, "example-instance"); err == nil || resources != 2 || pending != 2 {
		t.Fatal("expired pending evidence accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "compute ") {
		t.Fatal("legacy dispatch")
	}
}

func TestGoogleInstancePendingClosedModes(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("forbidden mode dispatched"); return nil, nil })
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	scope := googleOperationScope{kind: "zones", location: "us-central1-a"}
	resource := "projects/example-project/zones/us-central1-a/instances/example-instance"
	for _, selection := range []googleOperationSelection{{insertionID: "123"}, {operationID: "123"}, {pendingID: "123"}, {deletionID: "123"}} {
		if raw, err := r.selectedOperationInventory(context.Background(), target, scope, resource, selection); err == nil || len(raw) != 0 {
			t.Fatal("zonal mode broadened")
		}
	}
	common := commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber, zone: scope.location}
	for _, native := range []bool{true, false} {
		c := &ReadClient{commandTimeout: time.Second}
		if native {
			c.googleIdentity = r
		}
		if raw, err := c.readTargetPendingOperations(context.Background(), common, scope, resource); err == nil || len(raw) != 0 {
			t.Fatal("old wrapper accepted new zone")
		}
	}
}
