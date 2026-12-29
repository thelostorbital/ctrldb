// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupRunGrantRequiresReviewedNarrowBinding(t *testing.T) {
	r := backupTransferFixture(t)
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, fault := range []string{"none", "withheld", "unrelated binding", "missing", "wrong member", "extra member", "condition", "duplicate binding", "foreign role", "etag", "unexpected grant", "wrong case", "null", "duplicate key", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			binding := map[string]any{"role": "projects/example-project/roles/ctrldbTransferRunner", "members": []string{"serviceAccount:" + r.DR.Writer.Email}}
			policy := map[string]any{"version": 1, "etag": "reviewed-policy", "bindings": []any{binding}}
			enabled := true
			switch fault {
			case "withheld":
				enabled = false
				policy["bindings"] = []any{}
			case "unrelated binding":
				policy["bindings"] = []any{map[string]any{"role": "roles/viewer", "members": []string{"user:unrelated@example.invalid"}}, binding}
			case "missing":
				policy["bindings"] = []any{}
			case "wrong member":
				binding["members"] = []string{"serviceAccount:" + r.Home.Writer.Email}
			case "extra member":
				binding["members"] = []string{"serviceAccount:" + r.DR.Writer.Email, "user:foreign@example.invalid"}
			case "condition":
				policy["version"] = 3
				binding["condition"] = map[string]any{"expression": "true", "title": "unexpected"}
			case "duplicate binding":
				policy["bindings"] = []any{binding, binding}
			case "foreign role":
				binding["role"] = "projects/foreign-project/roles/ctrldbTransferRunner"
			case "etag":
				policy["etag"] = "changed-policy"
			case "unexpected grant":
				enabled = false
			case "wrong case":
				policy["Etag"] = policy["etag"]
				delete(policy, "etag")
			case "null":
				binding["members"] = nil
			}
			raw, err := json.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate key" {
				raw = append([]byte(`{"etag":"other",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := compareBackupRunGrant(raw, r, "ctrldbTransferRunner", "reviewed-policy", enabled, now)
			valid := fault == "none" || fault == "withheld" || fault == "unrelated binding"
			if (err == nil) != valid {
				t.Fatal("unexpected grant acceptance", err)
			}
			if !valid && got != (BackupRunGrantObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.Etag != "reviewed-policy" || got.TransferUniqueID != r.DR.Writer.UniqueID || got.PolicySHA256 == "" || got.Enabled != enabled || got.ObservedAt != now) {
				t.Fatal("missing reviewed binding")
			}
		})
	}
}

func TestBackupReplicationRejectsUnreviewedActivationBeforeProvider(t *testing.T) {
	for _, fault := range []string{"withheld", "missing policy etag"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", time.Second)
			r := BackupReplicationRequest{Configuration: backupTransferFixture(t), Name: "ctrldb-example", TransferCreatedAt: time.Now().Add(-time.Hour), SchedulerUpdateTime: time.Now().Add(-time.Minute), TransferStatus: "DISABLED", SchedulerState: "ENABLED", RunRoleID: "ctrldbTransferRunner", RunRoleEtag: "reviewed-role", DelegationOperator: "operator@example.invalid", RunPolicyEtag: "reviewed-policy", RunGrantEnabled: true}
			if fault == "withheld" {
				r.RunGrantEnabled = false
			} else {
				r.RunPolicyEtag = ""
			}
			got, err := client.ObserveBackupReplication(context.Background(), "operator@example.invalid", r)
			if err == nil || got != (BackupTransferObservation{}) {
				t.Fatal("unreviewed activation accepted")
			}
			if _, err := os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(err) {
				t.Fatal("unreviewed activation reached provider")
			}
		})
	}
}
