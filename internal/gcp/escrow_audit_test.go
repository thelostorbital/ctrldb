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

const escrowAuditComplete = `{"etag":"fictional-etag","auditConfigs":[{"service":"secretmanager.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`

func TestEscrowAuditCoverageIsServiceSpecific(t *testing.T) {
	p, err := parseBackupAuditPolicy([]byte(escrowAuditComplete))
	if err != nil || !escrowAuditCoverage([]backupAuditPolicy{p}) || backupAuditCoverage([]backupAuditPolicy{p}) {
		t.Fatal("incorrect service coverage", err)
	}
	for _, service := range []string{"allServices", "secretmanager.googleapis.com", "storage.googleapis.com"} {
		for _, kind := range []string{"DATA_READ", "DATA_WRITE"} {
			raw := `{"etag":"parent-etag","auditConfigs":[{"service":"` + service + `","auditLogConfigs":[{"logType":"` + kind + `","exemptedMembers":["group:operators@example.invalid"]}]}]}`
			parent, err := parseBackupAuditPolicy([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			if escrowAuditCoverage([]backupAuditPolicy{p, parent}) != (service == "storage.googleapis.com") {
				t.Fatal("wrong inherited exemption result", service, kind)
			}
		}
	}
}

func TestEscrowAuditRequiresCompleteStableHierarchy(t *testing.T) {
	for _, fault := range []string{"none", "exemption", "missing read", "missing write", "permission", "drift", "ancestry", "canceled", "expired"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := fixedClock()
			ticks := 0
			client.clock = func() time.Time {
				ticks++
				if fault == "expired" && ticks > 1 {
					return now.Add(time.Minute)
				}
				return now
			}
			ancestry := `[{"id":"example-project","type":"project"},{"id":"456","type":"organization"}]`
			if fault == "ancestry" {
				scriptResponseSequence(t, sdk, "projects_get-ancestors_example-project", ancestry, strings.ReplaceAll(ancestry, "456", "789"))
			} else {
				scriptResponse(t, sdk, "projects_get-ancestors_example-project", ancestry, 0)
			}
			scriptResponse(t, sdk, "projects_get-iam-policy_example-project", backupAuditEmpty, 0)
			policy := escrowAuditComplete
			code := 0
			switch fault {
			case "exemption":
				policy = strings.Replace(policy, `"logType":"DATA_READ"`, `"logType":"DATA_READ","exemptedMembers":["user:operator@example.invalid"]`, 1)
			case "missing read":
				policy = strings.Replace(policy, `{"logType":"DATA_READ"},`, "", 1)
			case "missing write":
				policy = strings.Replace(policy, `,{"logType":"DATA_WRITE"}`, "", 1)
			case "permission":
				code = 1
			}
			if fault == "drift" {
				scriptResponseSequence(t, sdk, "organizations_get-iam-policy_456", policy, strings.Replace(policy, "fictional-etag", "changed-etag", 1))
			} else {
				scriptResponse(t, sdk, "organizations_get-iam-policy_456", policy, code)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := client.ObserveEscrowAudit(ctx, "operator@example.invalid", request.Configuration)
			if (err == nil) != (fault == "none") {
				t.Fatal("unexpected result", err)
			}
			if fault != "none" {
				if len(got.JSON()) != 0 || got.SHA256() != "" {
					t.Fatal("partial evidence returned")
				}
				return
			}
			if !got.Matches("operator@example.invalid", desired, now) || got.Matches("foreign@example.invalid", desired, now) || got.Matches("operator@example.invalid", desired, now.Add(time.Minute)) || got.Matches("operator@example.invalid", desired, now.Add(-time.Second)) {
				t.Fatal("invalid evidence scope or lifetime")
			}
			copy := got.JSON()
			copy[0] = '!'
			if !got.Matches("operator@example.invalid", desired, now) {
				t.Fatal("mutable returned JSON")
			}
			got.data[0] = '!'
			if got.Matches("operator@example.invalid", desired, now) {
				t.Fatal("tampered evidence accepted")
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(commands)
			if strings.Count(text, "projects get-ancestors ") != 4 || strings.Count(text, "organizations get-iam-policy ") != 2 {
				t.Fatal("incomplete hierarchy observation")
			}
			for _, verb := range []string{" set-iam-policy ", " create ", " update ", " delete ", " access "} {
				if strings.Contains(text, verb) {
					t.Fatal("read-only check dispatched mutation or payload read")
				}
			}
		})
	}
}
