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

func googleRunRoleFixture(t *testing.T) (BackupTransferPlan, string) {
	t.Helper()
	plan, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	var role map[string]any
	if json.Unmarshal(plan.RunRoleJSON(), &role) != nil {
		t.Fatal("fixture")
	}
	role["name"], role["etag"] = "projects/example-project/roles/ctrldbTransferRunner", "reviewed-etag"
	raw, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	return plan, string(raw)
}

func TestGoogleBackupRunRoleCanonicalEvidenceAndRejections(t *testing.T) {
	for _, fault := range []string{"none", "explicit false", "etag", "project", "role", "permission", "disabled", "deleted", "title", "description", "unknown", "folded", "null", "duplicate", "trailing", "denied", "absent", "quota", "unavailable", "canceled", "deadline", "identity", "number", "invalid role"} {
		t.Run(fault, func(t *testing.T) {
			plan, good := googleRunRoleFixture(t)
			raw := good
			switch fault {
			case "explicit false":
				raw = `{"deleted":false,` + good[1:]
			case "etag":
				raw = strings.ReplaceAll(raw, "reviewed-etag", "changed-etag")
			case "project":
				raw = strings.ReplaceAll(raw, "projects/example-project", "projects/foreign-project")
			case "role":
				raw = strings.ReplaceAll(raw, "ctrldbTransferRunner", "foreignRole")
			case "permission":
				raw = strings.ReplaceAll(raw, "storagetransfer.jobs.run", "storagetransfer.jobs.update")
			case "disabled":
				raw = strings.ReplaceAll(raw, `"GA"`, `"DISABLED"`)
			case "deleted":
				raw = `{"deleted":true,` + good[1:]
			case "title", "description":
				var fields map[string]any
				_ = json.Unmarshal([]byte(raw), &fields)
				fields[fault] = "changed"
				encoded, _ := json.Marshal(fields)
				raw = string(encoded)
			case "unknown":
				raw = `{"unknown":true,` + good[1:]
			case "folded":
				raw = strings.ReplaceAll(raw, `"etag":`, `"Etag":`)
			case "null":
				raw = strings.ReplaceAll(raw, `"reviewed-etag"`, `null`)
			case "duplicate":
				raw = `{"etag":"reviewed-etag",` + good[1:]
			case "trailing":
				raw += `{}`
			}
			calls := 0
			client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/roles/ctrldbTransferRunner" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound role read or retry")
				}
				status := 200
				switch fault {
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "unavailable":
					status = 503
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			roleID := "ctrldbTransferRunner"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "deadline":
				client.commandTimeout = 50 * time.Millisecond
			case "identity":
				common.account = "foreign@example.com"
			case "number":
				common.projectNumber = "987654321"
			case "invalid role":
				roleID = "../foreign"
			}
			got, err := client.readBackupRunRole(ctx, common, plan, roleID, "reviewed-etag")
			if fault == "none" || fault == "explicit false" {
				want, compareErr := plan.CompareRunRole([]byte(good), roleID, "reviewed-etag", client.clock().UTC())
				if err != nil || compareErr != nil || got != want || calls != 1 {
					t.Fatal("canonical evidence changed", err)
				}
			} else if err == nil || got != (BackupRunRoleObservation{}) {
				t.Fatal("unsafe role accepted", fault)
			}
			if (fault == "canceled" || fault == "identity" || fault == "number" || fault == "invalid role") && calls != 0 {
				t.Fatal("invalid input dispatched")
			}
		})
	}
}

func TestGoogleBackupRunRoleReuseFreshnessAndDrift(t *testing.T) {
	plan, raw := googleRunRoleFixture(t)
	calls := 0
	client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	client.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, count int, wantError bool) {
		t.Helper()
		got, err := client.readBackupRunRole(ctx, common, plan, "ctrldbTransferRunner", "reviewed-etag")
		if (err != nil) != wantError || calls != count || (wantError && got != (BackupRunRoleObservation{})) {
			t.Fatal("wrong freshness or drift evidence", err, calls, count)
		}
	}
	check(context.Background(), 1, false)
	check(context.Background(), 1, false)
	check(withFreshReads(context.Background()), 2, false)
	noteProviderMutation("iam")
	check(context.Background(), 3, false)
	noteProviderMutation("escrow")
	check(context.Background(), 4, false)
	noteProviderMutation("all")
	check(context.Background(), 5, false)
	raw = strings.ReplaceAll(raw, "reviewed-etag", "changed-etag")
	check(withFreshReads(context.Background()), 6, true)
}
