// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestGoogleGuardedIdentityPreservesEvidenceAndRejections(t *testing.T) {
	for _, fault := range []string{"none", "credential replacement", "wrong project", "wrong account", "replacement", "etag", "unknown field", "permission", "absent", "transient", "malformed", "canceled", "combined bound"} {
		t.Run(fault, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			guard := deletionGuardFixture(t)
			guard.Account = "operator@example.com"
			common := commandContext{account: guard.Account, project: guard.Project, projectNumber: guard.ProjectNumber}
			base := r.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					response, err := base.RoundTrip(req)
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						if fault == "credential replacement" {
							if err := os.WriteFile(r.filename, []byte(`{"type":"invalid"}`), 0600); err != nil {
								t.Fatal(err)
							}
						}
						if fault == "canceled" {
							cancel()
						}
					}
					return response, err
				}
				calls++
				raw := string(guard.Original)
				status := 200
				switch fault {
				case "replacement":
					raw = strings.Replace(raw, "original-policy-uid", "replacement-policy-uid", 1)
				case "etag":
					raw = strings.Replace(raw, "YWJj", "ZGVm", 1)
				case "unknown field":
					raw = strings.TrimSuffix(raw, "}") + `,"unknown":true}`
				case "permission":
					status = 403
				case "absent":
					status = 404
				case "transient":
					status = 503
				case "malformed":
					raw = `null`
				case "combined bound":
					raw = `{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/example-guard","displayName":"` + strings.Repeat("x", 65350) + `"}`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			if fault == "wrong project" {
				guard.ProjectNumber = "987654321"
			}
			if fault == "wrong account" {
				guard.Account = "other@example.com"
				common.account = guard.Account
			}
			c.reuseIdentities()
			got, policy, err := c.readSDKGuardedIdentity(ctx, runtime, common, guard)
			success := fault == "none" || fault == "credential replacement" || fault == "replacement" || fault == "etag"
			if (err == nil) != success {
				t.Fatal("unexpected guarded decision", fault, err)
			}
			if success {
				want, e := parseDeploymentDeletionGuard(guard.Original, guard, fixedClock())
				changed := fault == "replacement" || fault == "etag"
				if e != nil || got != common || bytes.Equal(policy, want) == changed || calls != 1 || *counts != [3]int{1, 1, 1} {
					t.Fatal("combined evidence changed", e, *counts, calls)
				}
			} else if len(policy) != 0 || got != (commandContext{}) {
				t.Fatal("partial guarded evidence escaped")
			}
			if calls > 1 {
				t.Fatal("policy read retried")
			}
			if (fault == "wrong account" || fault == "wrong project" || fault == "canceled") && calls != 0 {
				t.Fatal("policy read after identity failure or cancellation")
			}
			if fault == "combined bound" && len(c.identities.entries) != 0 {
				t.Fatal("oversized combined snapshot cached")
			}
			for _, command := range commandLog(t, sdk) {
				if strings.Contains(command, "sdk-identity") || strings.Contains(command, "iam policies") {
					t.Fatal("legacy fallback dispatched")
				}
			}
		})
	}
}

func TestGoogleGuardedIdentityReuseFreshnessAndEnvelope(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, runtime, _ := googleSnapshotClientFixture(t, r)
	guard := deletionGuardFixture(t)
	guard.Account = "operator@example.com"
	target := sdkIdentitySnapshotTarget{Account: guard.Account, Project: guard.Project, Guard: &sdkIdentityGuardTarget{ProjectNumber: guard.ProjectNumber, PolicyID: guard.PolicyID}}
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(guard.Original)), Request: req}, nil
	})
	c.reuseIdentities()
	check := func(ctx context.Context) {
		t.Helper()
		result, err := c.identitySnapshot(ctx, runtime, target)
		if err != nil {
			t.Fatal(err)
		}
		var envelope map[string]json.RawMessage
		if json.Unmarshal(result.Stdout, &envelope) != nil || len(envelope) != 2 {
			t.Fatal("combined envelope changed")
		}
		common := commandContext{account: guard.Account, project: guard.Project, projectNumber: guard.ProjectNumber}
		got, version, err := parseSDKIdentitySnapshot(envelope["identity"], common)
		if err != nil || got != common || version != runtime.version {
			t.Fatal("identity envelope changed", err)
		}
		gotPolicy, err := parseDeploymentDeletionGuard(envelope["guard"], guard, fixedClock())
		want, e := parseDeploymentDeletionGuard(guard.Original, guard, fixedClock())
		if err != nil || e != nil || !bytes.Equal(gotPolicy, want) {
			t.Fatal("guard envelope changed")
		}
	}
	check(context.Background())
	check(context.Background())
	if calls != 1 {
		t.Fatal("guarded snapshot reuse lost")
	}
	check(withFreshReads(context.Background()))
	noteProviderMutation("iam")
	check(context.Background())
	if calls != 3 || *counts != [3]int{1, 3, 3} {
		t.Fatal("guard and identity freshness diverged", calls, *counts)
	}
}
