// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBackupRunRoleRequiresExactReviewedRole(t *testing.T) {
	p, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, fault := range []string{"none", "explicit false", "etag", "foreign project", "different role", "extra permission", "duplicate permission", "empty permissions", "disabled", "deleted", "title", "description", "unknown", "wrong case", "null", "duplicate", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal(p.RunRoleJSON(), &w) != nil {
				t.Fatal("fixture")
			}
			w["name"], w["etag"] = "projects/example-project/roles/ctrldbTransferRunner", "reviewed-etag"
			switch fault {
			case "explicit false":
				w["deleted"] = false
			case "etag":
				w["etag"] = "new-etag"
			case "foreign project":
				w["name"] = "projects/foreign-project/roles/ctrldbTransferRunner"
			case "different role":
				w["name"] = "projects/example-project/roles/foreignRole"
			case "extra permission":
				w["includedPermissions"] = []string{"storagetransfer.jobs.run", "storagetransfer.jobs.update"}
			case "duplicate permission":
				w["includedPermissions"] = []string{"storagetransfer.jobs.run", "storagetransfer.jobs.run"}
			case "empty permissions":
				w["includedPermissions"] = []string{}
			case "disabled":
				w["stage"] = "DISABLED"
			case "deleted":
				w["deleted"] = true
			case "title":
				w["title"] = "foreign role"
			case "description":
				w["description"] = "different scope"
			case "unknown":
				w["unknown"] = true
			case "wrong case":
				w["Etag"] = w["etag"]
				delete(w, "etag")
			case "null":
				w["deleted"] = nil
			}
			raw, err := json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate" {
				raw = append([]byte(`{"etag":"different",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := p.CompareRunRole(raw, "ctrldbTransferRunner", "reviewed-etag", now)
			valid := fault == "none" || fault == "explicit false"
			if (err == nil) != valid {
				t.Fatal("role comparison mismatch", err)
			}
			if !valid && got != (BackupRunRoleObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.BindingSHA256 != p.BindingSHA256() || got.Etag != "reviewed-etag" || got.SHA256 == "" || got.ObservedAt != now) {
				t.Fatal("missing role binding")
			}
		})
	}
}
