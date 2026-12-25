// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBackupTransferAgentReceiptRequiresExactProjectIdentity(t *testing.T) {
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, fault := range []string{"none", "other project", "other domain", "missing email", "missing subject", "number subject", "empty subject", "unknown", "case", "null", "duplicate", "trailing", "invalid project", "invalid number", "zero time"} {
		t.Run(fault, func(t *testing.T) {
			wire := map[string]any{"accountEmail": "project-123456789012@storage-transfer-service.iam.gserviceaccount.com", "subjectId": "123456789012345678901"}
			project, number, at := "example-project", "123456789012", now
			switch fault {
			case "other project":
				wire["accountEmail"] = "project-999999999999@storage-transfer-service.iam.gserviceaccount.com"
			case "other domain":
				wire["accountEmail"] = "project-123456789012@example.invalid"
			case "missing email":
				delete(wire, "accountEmail")
			case "missing subject":
				delete(wire, "subjectId")
			case "number subject":
				wire["subjectId"] = 12345
			case "empty subject":
				wire["subjectId"] = ""
			case "unknown":
				wire["created"] = true
			case "case":
				wire["SubjectId"] = wire["subjectId"]
				delete(wire, "subjectId")
			case "null":
				wire["subjectId"] = nil
			case "invalid project":
				project = "../foreign"
			case "invalid number":
				number = "0"
			case "zero time":
				at = time.Time{}
			}
			raw, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate" {
				raw = append([]byte(`{"subjectId":"999",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := ParseBackupTransferAgent(raw, project, number, at)
			if (err == nil) != (fault == "none") {
				t.Fatal("unexpected agent receipt acceptance", err)
			}
			if fault != "none" && got != (BackupTransferAgentIdentity{}) {
				t.Fatal("partial identity evidence")
			}
			if fault == "none" && (got.Project != project || got.ProjectNumber != number || got.SubjectID != "123456789012345678901" || got.SHA256 == "" || got.ObservedAt != now) {
				t.Fatal("missing receipt binding")
			}
		})
	}
}
