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

func TestBackupTagsHomeAndDRUseExactDirectParents(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		t.Run(class, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC) }
			r := backupDenyFixture(t, class)
			backupTagResponses(t, sdk, r, "none")
			common := commandContext{account: "operator@example.invalid", project: r.Configuration.Project(), projectNumber: r.ProjectNumber}
			observation, err := client.observeBackupTags(context.Background(), common, r)
			if err != nil {
				t.Fatal(err)
			}
			target, err := backupTarget(r)
			if err != nil {
				t.Fatal(err)
			}
			if observation.ValueID != r.TagValueID || observation.Location != target.location || observation.Parent != "//storage.googleapis.com/projects/_/buckets/"+target.bucket || observation.SHA256 == "" {
				t.Fatal("wrong direct attachment")
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(commands)
			for _, flag := range []string{"--parent=" + observation.Parent, "--location=" + target.location, "--account=" + common.account, "--project=" + common.project} {
				if !strings.Contains(text, flag) {
					t.Fatal("missing exact discovery argument", flag)
				}
			}
			if strings.Contains(text, "--limit") || strings.Contains(text, "--filter") {
				t.Fatal("binding inventory truncated")
			}
		})
	}
}

func TestBackupTagFieldsRejectAmbiguity(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":null}`, `{"Name":"x"}`, `{"name parent":"x"}`, `{"name":"x","name":"x"}`, `{"name":1}`, `{"name":"x"} {}`, `{"name":"x","unknown":"y"}`} {
		if _, err := backupTagFields([]byte(raw), "name"); err == nil {
			t.Fatal("accepted ambiguous metadata", raw)
		}
	}
	if fields, err := backupTagFields([]byte(`{"name":"tagKeys/123"}`), "name"); err != nil || fields["name"] != "tagKeys/123" {
		t.Fatal("valid metadata rejected", err)
	}
}

func TestBackupTagTargetRejectsAmbiguousRecoveryLocation(t *testing.T) {
	for _, fault := range []string{"same bucket", "same region", "invalid key"} {
		t.Run(fault, func(t *testing.T) {
			r := backupDenyFixture(t, BackupDR)
			if _, err := backupTarget(r); err != nil {
				t.Fatal("invalid baseline", err)
			}
			r.Configuration = backupDenyManifest(t, r.Configuration, func(p map[string]any) {
				replication := p["replication"].(map[string]any)
				switch fault {
				case "same bucket":
					replication["drBucket"] = p["bucket"]
				case "same region":
					replication["regions"] = []any{r.Configuration.Region()}
				case "invalid key":
					p["protection"].(map[string]any)["denyPolicy"].(map[string]any)["tagKey"] = "invalid/key"
				}
			})
			if _, err := backupTarget(r); err == nil {
				t.Fatal("ambiguous protection target accepted")
			}
		})
	}
}
