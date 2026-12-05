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

func TestGoogleAdministrativeFirewallPendingCache(t *testing.T) {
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
	check := func(ctx context.Context, name string, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readAdministrativeFirewallPending(ctx, common, name)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != `[{"id":"18446744073709551615","status":"RUNNING"}]` {
			t.Fatal("canonical projection")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, "example-firewall", 1, false)
	raw[0] = 'x'
	check(ctx, "example-firewall", 1, false)
	noteProviderMutation("lock")
	check(ctx, "example-firewall", 1, false)
	noteProviderMutation("project")
	check(ctx, "example-firewall", 2, false)
	check(withFreshReads(ctx), "example-firewall", 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, "example-firewall", 4, false)
	check(ctx, "another-firewall", 5, false)
	fail = true
	check(withFreshReads(ctx), "another-firewall", 6, true)
	check(ctx, "another-firewall", 7, true)
	fail = false
	check(ctx, "another-firewall", 8, false)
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
		check(ctx, "another-firewall", 8, true)
		common = original
	}
}

func TestGoogleAdministrativeFirewallPendingAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "expired", "timeout zero", "timeout large", "account", "project", "number", "name"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx := context.Background()
			name := "example-firewall"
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
			if raw, err := c.readAdministrativeFirewallPending(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}
