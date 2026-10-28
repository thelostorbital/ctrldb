// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleBackupRunGrantCanonicalAndFresh(t *testing.T) {
	r := backupTransferFixture(t)
	common := commandContext{account: "operator@example.com", project: r.Home.Configuration.Project(), projectNumber: r.Home.ProjectNumber}
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	baseline := map[string]BackupRunGrantObservation{}
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "withheld", "omitted bindings", "unrelated drift", "late etag", "missing grant", "wrong member", "extra member", "condition", "duplicate binding", "malformed", "unknown", "duplicate field", "denied", "canceled", "deadline"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				expected := backupReplicationExpectation{roleID: "ctrldbTransferRunner", policyEtag: "AQAB", runGrant: fault != "withheld" && fault != "omitted bindings"}
				binding := map[string]any{"role": "projects/example-project/roles/ctrldbTransferRunner", "members": []string{"serviceAccount:" + r.DR.Writer.Email}}
				policy := map[string]any{"etag": expected.policyEtag, "version": 1, "bindings": []any{binding}}
				if !expected.runGrant {
					policy["bindings"] = []any{}
				}
				if fault == "omitted bindings" {
					delete(policy, "bindings")
				}
				first, _ := json.Marshal(policy)
				switch fault {
				case "unrelated drift":
					policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/viewer", "members": []string{"user:other@example.invalid"}})
				case "late etag":
					policy["etag"] = "ACAB"
				case "missing grant":
					policy["bindings"] = []any{}
				case "wrong member":
					binding["members"] = []string{"serviceAccount:" + r.Home.Writer.Email}
				case "extra member":
					binding["members"] = []string{"serviceAccount:" + r.DR.Writer.Email, "user:other@example.invalid"}
				case "condition":
					policy["version"] = 3
					binding["condition"] = map[string]any{"expression": "true", "title": "unexpected"}
				case "duplicate binding":
					policy["bindings"] = []any{binding, binding}
				case "unknown":
					policy["future"] = true
				}
				second, _ := json.Marshal(policy)
				if fault == "malformed" {
					second = []byte(`{`)
				}
				if fault == "duplicate field" {
					second = append([]byte(`{"etag":"ACAB",`), second[1:]...)
				}
				c, sdk := testReadClient(t, "valid", 5*time.Second)
				c.clock = func() time.Time { return now }
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", string(first), string(second))
				codes := []int{200, 200}
				if fault == "denied" {
					codes[1] = 403
					second = []byte(`{"error":{"message":"sensitive provider detail"}}`)
					scriptResponse(t, sdk, "projects_get-iam-policy_example-project.2", "sensitive provider detail", 23)
				}
				reader, _ := identityReaderFixture(t, identityUserFixture, strings.ReplaceAll(identityProjectFixture, "123456789", common.projectNumber), 200)
				calls := projectPolicyResponses(t, reader, projectPolicyBindings, []string{string(first), string(second)}, codes)
				if native {
					c.googleIdentity = reader
				}
				c.reuseIdentities()
				initial, err := c.readBackupRunGrant(context.Background(), common, r, expected)
				want, wantErr := compareBackupRunGrant(first, r, expected.roleID, expected.policyEtag, expected.runGrant, now)
				if err != nil || wantErr != nil || initial != want {
					t.Fatal("initial canonical grant", err, wantErr)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				if fault == "deadline" {
					var expiredCancel context.CancelFunc
					ctx, expiredCancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer expiredCancel()
				}
				got, err := c.readBackupRunGrant(ctx, common, r, expected)
				valid := fault == "none" || fault == "withheld" || fault == "omitted bindings" || fault == "unrelated drift"
				if (err == nil) != valid {
					t.Fatal("grant decision", err)
				}
				if valid {
					want, wantErr = compareBackupRunGrant(second, r, expected.roleID, expected.policyEtag, expected.runGrant, now)
					if wantErr != nil || got != want {
						t.Fatal("canonical policy hash or observation changed", wantErr)
					}
					if !native {
						baseline[fault] = got
					} else if got != baseline[fault] {
						t.Fatal("legacy/native evidence differs")
					}
					if fault == "unrelated drift" && got.PolicySHA256 == initial.PolicySHA256 {
						t.Fatal("outer replication bracket cannot detect unrelated policy drift")
					}
				} else if got != (BackupRunGrantObservation{}) || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("partial or sensitive evidence")
				}
				count := 2
				if fault == "canceled" || fault == "deadline" {
					count = 1
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if *calls != count || strings.Contains(log, "projects get-iam-policy") {
						t.Fatal("policy count or fallback", *calls, count)
					}
				} else if strings.Count(log, "projects get-iam-policy") != count {
					t.Fatal("legacy freshness", log)
				}
				for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
					if strings.Contains(log, verb) {
						t.Fatal("grant observation mutated")
					}
				}
			})
		}
	}
}
