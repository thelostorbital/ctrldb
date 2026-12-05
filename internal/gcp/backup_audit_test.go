// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const backupAuditComplete = `{"etag":"fictional-etag","auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"ADMIN_READ"},{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`
const backupAuditEmpty = `{"etag":"fictional-etag"}`

func TestBackupAuditUnionAndInheritedExemptions(t *testing.T) {
	p, err := parseBackupAuditPolicy([]byte(backupAuditComplete))
	if err != nil || !backupAuditCoverage([]backupAuditPolicy{p}) {
		t.Fatal("valid audit coverage refused", err)
	}
	project, err := parseBackupAuditPolicy([]byte(`{"etag":"project-etag","auditConfigs":[{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"ADMIN_READ"},{"logType":"DATA_WRITE"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	parent, err := parseBackupAuditPolicy([]byte(`{"etag":"parent-etag","auditConfigs":[{"service":"secretmanager.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !backupAuditCoverage([]backupAuditPolicy{project, parent}) || backupAuditCoverage([]backupAuditPolicy{project}) {
		t.Fatal("hierarchy coverage union incorrect")
	}
	for _, service := range []string{"allServices", "storage.googleapis.com", "secretmanager.googleapis.com"} {
		exempt, err := parseBackupAuditPolicy([]byte(`{"etag":"ancestor-etag","auditConfigs":[{"service":"` + service + `","auditLogConfigs":[{"logType":"DATA_WRITE","exemptedMembers":["group:operators@example.invalid"]}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if backupAuditCoverage([]backupAuditPolicy{p, exempt}) {
			t.Fatal("ancestor exemption erased by local enablement")
		}
	}
}

func TestBackupAuditRejectsMalformedPolicyAndAncestry(t *testing.T) {
	for _, raw := range []string{"null", backupAuditComplete + " {}", strings.Replace(backupAuditComplete, `"etag":`, `"etag":"duplicate","etag":`, 1), strings.Replace(backupAuditComplete, "logType", "LogType", 1), strings.Replace(backupAuditComplete, "ADMIN_READ", "UNKNOWN", 1), strings.Replace(backupAuditComplete, "DATA_READ", "DATA_WRITE", 1), `{"etag":"x","auditConfigs":null}`, `{"etag":"x","auditConfigs":[{"service":"allServices","auditLogConfigs":[]}]}`} {
		if _, err := parseBackupAuditPolicy([]byte(raw)); err == nil {
			t.Fatal("malformed audit policy accepted", raw)
		}
	}
	common := commandContext{project: "example-project", projectNumber: "123456789"}
	for _, raw := range []string{`[]`, `null`, `[{"id":"other-project","type":"project"}]`, `[{"id":"example-project","type":"project"},{"id":"123","type":"folder"}]`, `[{"id":"example-project","type":"project"},{"id":"123","type":"organization"},{"id":"456","type":"folder"}]`, `[{"id":"example-project","type":"project"},{"id":"123","type":"folder"},{"id":"123","type":"folder"},{"id":"456","type":"organization"}]`} {
		if _, err := parseBackupAncestry([]byte(raw), common); err == nil {
			t.Fatal("invalid ancestry accepted")
		}
	}
	for _, id := range []string{common.project, common.projectNumber} {
		if _, err := parseBackupAncestry([]byte(`[{"id":"`+id+`","type":"project"}]`), common); err != nil {
			t.Fatal("standalone project rejected", err)
		}
	}
}

func TestBackupAuditReadChecksEveryAncestorAndDrift(t *testing.T) {
	for _, fault := range []string{"none", "parent permission denied", "parent exemption", "ancestry drift", "policy drift", "missing coverage"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			r := backupDenyFixture(t, BackupHome)
			r.ProjectNumber = "123456789"
			ancestry := `[{"id":"example-project","type":"project"},{"id":"123","type":"folder"},{"id":"456","type":"organization"}]`
			key := "projects_get-ancestors_example-project"
			if fault == "ancestry drift" {
				scriptResponseSequence(t, sdk, key, ancestry, strings.Replace(ancestry, `"456"`, `"789"`, 1))
			} else {
				scriptResponse(t, sdk, key, ancestry, 0)
			}
			scriptResponse(t, sdk, "projects_get-iam-policy_example-project", backupAuditEmpty, 0)
			scriptResponse(t, sdk, "resource-manager_folders_get-iam-policy_123", backupAuditEmpty, 0)
			policy := backupAuditComplete
			exitCode := 0
			switch fault {
			case "parent permission denied":
				exitCode = 1
			case "parent exemption":
				policy = strings.Replace(policy, `"logType":"DATA_WRITE"`, `"logType":"DATA_WRITE","exemptedMembers":["user:operator@example.invalid"]`, 1)
			case "missing coverage":
				policy = backupAuditEmpty
			}
			key = "organizations_get-iam-policy_456"
			if fault == "policy drift" {
				scriptResponseSequence(t, sdk, key, policy, strings.Replace(policy, "fictional-etag", "changed-etag", 1))
			} else {
				scriptResponse(t, sdk, key, policy, exitCode)
			}
			got, err := client.ObserveBackupAudit(context.Background(), "operator@example.invalid", r)
			if (err == nil) != (fault == "none") {
				t.Fatal("audit read mismatch", fault, err)
			}
			if fault != "none" && got != (BackupAuditObservation{}) {
				t.Fatal("failed audit discovery returned evidence")
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(commands)
			for _, verb := range []string{" set-iam-policy ", " update ", " create ", " delete "} {
				if strings.Contains(text, verb) {
					t.Fatal("read changed IAM")
				}
			}
			if fault == "none" && (got.SHA256 == "" || got.ObservedAt != now || strings.Count(text, "projects get-ancestors ") != 4 || strings.Count(text, "organizations get-iam-policy ") != 2) {
				t.Fatal("missing complete hierarchy bracket")
			}
		})
	}
}
