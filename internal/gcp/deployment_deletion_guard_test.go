// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func deletionGuardFixture(t *testing.T) deploymentDeletionGuardRequest {
	t.Helper()
	r := deploymentDeletionGuardRequest{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", PolicyID: "example-guard"}
	r.Original = json.RawMessage(`{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/example-guard","uid":"original-policy-uid","kind":"DenyPolicy","etag":"YWJj","createTime":"2026-01-01T00:00:00Z","updateTime":"2026-01-01T00:00:00Z","displayName":"Example deletion guard","annotations":{"environment":"example"},"rules":[{"denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"deniedPermissions":["storage.googleapis.com/buckets.delete","cloudresourcemanager.googleapis.com/projects.delete"]}}]}`)
	return r
}
func TestDeploymentDeletionGuardStrictShape(t *testing.T) {
	r := deletionGuardFixture(t)
	now := time.Date(2026, 9, 26, 0, 0, 0, 0, time.UTC)
	if _, err := parseDeploymentDeletionGuard(r.Original, r, now); err != nil {
		t.Fatal(err)
	}
	base := string(r.Original)
	for _, bad := range []string{
		"null", base + "{}", strings.Replace(base, `"uid":`, `"UID":`, 1), strings.Replace(base, `"uid":`, `"uid":"duplicate","uid":`, 1),
		strings.Replace(base, `"kind":"DenyPolicy"`, `"kind":null`, 1),
		strings.Replace(base, `"denyRule":{`, `"denyRule":{"denialCondition":{"expression":"true"},`, 1),
		strings.Replace(base, `"denyRule":{`, `"denyRule":{"exceptionPrincipals":[],`, 1),
		strings.Replace(base, `"denyRule":{`, `"denyRule":{"exceptionPermissions":[],`, 1),
		strings.Replace(base, "principalSet://goog/public:all", "user:operator@example.invalid", 1),
		strings.Replace(base, "cloudresourcemanager.googleapis.com/projects.delete", "storage.googleapis.com/buckets.delete", 1),
		strings.Replace(base, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", 1),
		strings.Replace(base, `"etag":"YWJj",`, "", 1),
		strings.Replace(base, `"kind":"DenyPolicy"`, `"kind":"DenyPolicy","deleteTime":"2026-01-02T00:00:00Z"`, 1),
	} {
		got, err := parseDeploymentDeletionGuard([]byte(bad), r, now)
		if err == nil || got != nil {
			t.Fatal("unsafe policy admitted")
		}
	}
}
func TestDeploymentDeletionGuardReadbackRefusesDrift(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "etag drift", "creation drift", "annotation drift", "permission denied", "wrong project", "expired", "clock rollback", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			installIdentitySnapshotSDK(t, c, sdk, "none")
			r := deletionGuardFixture(t)
			first, second := string(r.Original), string(r.Original)
			code := 0
			switch fault {
			case "replacement":
				second = strings.Replace(second, "original-policy-uid", "replacement-policy-uid", 1)
			case "etag drift":
				second = strings.Replace(second, "YWJj", "ZGVm", 1)
			case "creation drift":
				second = strings.ReplaceAll(second, "2026-01-01", "2026-01-02")
			case "annotation drift":
				second = strings.Replace(second, `"environment":"example"`, `"environment":"changed"`, 1)
			case "permission denied":
				code = 1
			case "wrong project":
				r.ProjectNumber = "987654321"
			}
			key := "iam_policies_get_" + r.PolicyID
			if code != 0 {
				scriptResponse(t, sdk, key, first, code)
			} else {
				scriptResponseSequence(t, sdk, key, first, second)
			}
			calls := 0
			c.clock = func() time.Time {
				calls++
				at := fixedClock()
				if calls > 1 {
					if fault == "expired" {
						return at.Add(2 * time.Minute)
					}
					if fault == "clock rollback" {
						return at.Add(-time.Second)
					}
				}
				return at
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeDeploymentDeletionGuard(ctx, r)
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if err != nil && (len(got.original) != 0 || !got.observedAt.IsZero() || !got.validUntil.IsZero()) {
				t.Fatal("partial evidence escaped")
			}
			// Read-only, and the guard is read twice at the exact project
			// attachment point through the selected credentials.
			guardReads := 0
			for _, request := range c.googleIdentity.base.(*gcloudEmulation).sent() {
				if request.Method != http.MethodGet {
					t.Fatal("read mutated policy", request.Method, request.URL.Path)
				}
				if strings.HasPrefix(request.URL.Path, "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/") {
					guardReads++
				}
			}
			if fault == "none" && (guardReads != 2 || !got.observedAt.Equal(fixedClock())) {
				t.Fatal("identity bracket missing", guardReads)
			}
		})
	}
}
