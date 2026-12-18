// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBackupSchedulerRejectsInvocationAndActivationDrift(t *testing.T) {
	p, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	now := at.Add(time.Minute)
	for _, fault := range []string{"none", "enabled expected", "provider defaults", "timestamp offset", "state", "disabled", "update failed", "timestamp", "target", "body", "identity", "scope", "cadence", "zone", "deadline", "retry count", "retry duration", "static header", "oidc", "other target", "unknown", "wrong case", "null", "duplicate", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal(p.SchedulerJSON(), &w) != nil {
				t.Fatal("fixture")
			}
			state := "PAUSED"
			w["state"], w["userUpdateTime"] = state, at.Format(time.RFC3339Nano)
			target := w["httpTarget"].(map[string]any)
			retry := w["retryConfig"].(map[string]any)
			oauth := target["oauthToken"].(map[string]any)
			switch fault {
			case "enabled expected":
				state = "ENABLED"
				w["state"] = state
			case "provider defaults":
				retry["minBackoffDuration"], retry["maxBackoffDuration"], retry["maxDoublings"] = "5s", "3600s", 5
				delete(retry, "retryCount")
				target["headers"].(map[string]any)["User-Agent"] = "Google-Cloud-Scheduler"
			case "timestamp offset":
				w["userUpdateTime"] = "2026-09-18T01:00:00+01:00"
			case "state":
				w["state"] = "ENABLED"
			case "disabled":
				w["state"] = "DISABLED"
			case "update failed":
				w["state"] = "UPDATE_FAILED"
			case "timestamp":
				w["userUpdateTime"] = now.Format(time.RFC3339Nano)
			case "target":
				target["uri"] = "https://example.invalid/run"
			case "body":
				target["body"] = "e30="
			case "identity":
				oauth["serviceAccountEmail"] = "foreign@example-project.iam.gserviceaccount.com"
			case "scope":
				oauth["scope"] = "https://www.googleapis.com/auth/devstorage.read_only"
			case "cadence":
				w["schedule"] = "* * * * *"
			case "zone":
				w["timeZone"] = "America/New_York"
			case "deadline":
				w["attemptDeadline"] = "180s"
			case "retry count":
				retry["retryCount"] = 1
			case "retry duration":
				retry["maxRetryDuration"] = "60s"
			case "static header":
				target["headers"].(map[string]any)["Authorization"] = "synthetic-no-credential"
			case "oidc":
				target["oidcToken"] = map[string]any{"serviceAccountEmail": oauth["serviceAccountEmail"]}
			case "other target":
				w["pubsubTarget"] = map[string]any{}
			case "unknown":
				w["unknown"] = true
			case "wrong case":
				w["Name"] = w["name"]
				delete(w, "name")
			case "null":
				target["oauthToken"] = nil
			}
			raw, err := json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate" {
				raw = append([]byte(`{"state":"ENABLED",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := p.CompareScheduler(raw, at, now, state)
			valid := fault == "none" || fault == "enabled expected" || fault == "provider defaults" || fault == "timestamp offset"
			if (err == nil) != valid {
				t.Fatal("comparison mismatch", err)
			}
			if !valid && got != (BackupSchedulerObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.BindingSHA256 != p.BindingSHA256() || got.SHA256 == "" || got.State != state || got.UserUpdateTime != at || got.ObservedAt != now) {
				t.Fatal("missing binding")
			}
		})
	}
	for _, state := range []string{"", "DISABLED", "UPDATE_FAILED"} {
		if _, err := p.CompareScheduler(p.SchedulerJSON(), at, now, state); err == nil {
			t.Fatal("unsupported expectation")
		}
	}
	if _, err := p.CompareScheduler(p.SchedulerJSON(), time.Time{}, now, "PAUSED"); err == nil {
		t.Fatal("missing timestamp")
	}
}
