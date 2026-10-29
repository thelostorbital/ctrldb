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

func TestGoogleAddressPendingCache(t *testing.T) {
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
		return inheritedRoleHTTPResponse(req, `{"items":[{"id":"18446744073709551615","status":"RUNNING"}]}`, 200), nil
	})
	region := "us-central1"
	check := func(ctx context.Context, name string, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readAddressPending(ctx, common, region, name)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != `[{"id":"18446744073709551615","status":"RUNNING"}]` {
			t.Fatal("canonical projection")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, "example-address", 1, false)
	raw[0] = 'x'
	check(ctx, "example-address", 1, false)
	noteProviderMutation("lock")
	check(ctx, "example-address", 1, false)
	noteProviderMutation("project")
	check(ctx, "example-address", 2, false)
	check(withFreshReads(ctx), "example-address", 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, "example-address", 4, false)
	check(ctx, "another-address", 5, false)
	fail = true
	check(withFreshReads(ctx), "another-address", 6, true)
	check(ctx, "another-address", 7, true)
	fail = false
	check(ctx, "another-address", 8, false)
	region = "europe-west1"
	check(ctx, "another-address", 9, false)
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
		check(ctx, "another-address", 9, true)
		common = original
	}
}

func TestGoogleAddressPendingAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "expired", "timeout zero", "timeout large", "account", "project", "number", "name", "region"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx := context.Background()
			name := "example-address"
			region := "us-central1"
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
			case "region":
				region = "../foreign"
			}
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			if raw, err := c.readAddressPending(ctx, common, region, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func TestGoogleAddressPendingPagesAndScope(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		q := req.URL.Query()
		want := `(targetLink eq ".*\bhttps://www\.googleapis\.com/compute/v1/projects/example\-project/regions/us\-central1/addresses/example\-address\b.*")(status ne DONE)`
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations" || q.Get("filter") != want || q.Get("fields") != googleTargetPendingOperationsProjection || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("regional pending scope")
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
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	raw, err := c.readAddressPending(context.Background(), common, "us-central1", "example-address")
	if err != nil || calls != 2 || string(raw) != `[{"id":"18446744073709551615","status":"RUNNING"}]` {
		t.Fatal("late blocking evidence", err)
	}
	for _, resource := range []string{"projects/example-project/global/addresses/example-address", "projects/example-project/regions/europe-west1/addresses/example-address", "projects/foreign-project/regions/us-central1/addresses/example-address", "projects/example-project/regions/us-central1/addresses/example-address/extra"} {
		if validGooglePendingTarget(common.project, googleOperationScope{kind: "regions", location: "us-central1"}, resource) {
			t.Fatal("invalid target accepted")
		}
	}
}

func TestGoogleAddressPendingOrderedReuse(t *testing.T) {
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
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	for range 2 {
		if err := c.requireAddressAbsence(context.Background(), common, "us-central1", "example-address"); err != nil {
			t.Fatal(err)
		}
	}
	if resources != 1 || pending != 1 {
		t.Fatal("duplicate window changed")
	}
	now = now.Add(readDedupWindow)
	if err := c.requireAddressAbsence(context.Background(), common, "us-central1", "example-address"); err == nil || resources != 2 || pending != 2 {
		t.Fatal("expired pending evidence accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "compute ") {
		t.Fatal("legacy dispatch")
	}
}
