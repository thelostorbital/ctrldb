// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func policyReadbackFixture(t *testing.T, mode string) (policyJournalFixture, *ReadClient, string, string) {
	t.Helper()
	f := newPolicyJournalFixture(t, "")
	c, sdk := testReadClient(t, "valid", 5*time.Second)
	f.boundary = c.boundary
	f.runtime.root = filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))
	if _, _, err := f.execute(context.Background()); err != nil {
		t.Fatal("initial upload", err)
	}
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	var metadata map[string]any
	if json.Unmarshal(f.raw, &metadata) != nil {
		t.Fatal("fixture")
	}
	metadata["crc32c_hash"] = metadata["crc32c"]
	delete(metadata, "crc32c")
	delete(metadata, "contentType")
	encode := func(v map[string]any) string { return sdkRecordMetadataFixtureJSON(t, v) }
	before := encode(metadata)
	switch mode {
	case "replacement":
		metadata["generation"] = "125"
	case "metadata-change":
		metadata["metageneration"] = "2"
	case "checksum":
		metadata["crc32c_hash"] = "AAAAAA=="
	case "wrong-name":
		metadata["name"] = "locks/foreign.json"
	case "wrong-bucket":
		metadata["bucket"] = "foreign-control"
	case "missing-meta":
		delete(metadata, "metageneration")
	}
	after := encode(metadata)
	if mode != "replacement" {
		before = after
	}
	calls := filepath.Join(sdk, "metadata-calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\nprintf '%s\\n' \"$6\" >> " + quote(calls) + "\n"
	script += "if [ -e " + quote(calls+".once") + " ]; then printf '%s' " + quote(after) + "; else printf x > " + quote(calls+".once") + "; printf '%s' " + quote(before) + "; fi\n"
	if mode == "tamper" {
		script += "printf '{}' > " + quote(f.journal.path("intent")) + "\n"
	}
	if mode == "denied" {
		script += "exit 23\n"
	}
	if err := os.WriteFile(f.runtime.python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for suffix, raw := range map[string]string{".before": before, ".after": after} {
		if err := os.WriteFile(f.runtime.python+suffix, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pinned := objectURL(f.journal.target.Bucket, f.journal.target.Object) + "#124"
	content := string(f.journal.target.Content)
	if mode == "media-corruption" {
		content += " "
	}
	scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), content, 0)
	if mode == "project-change" {
		scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
	}
	return f, c, sdk, calls
}

func TestDeploymentPolicyReadbackPinsOriginalGenerationAndContent(t *testing.T) {
	f, c, sdk, calls := policyReadbackFixture(t, "")
	handle, err := f.journal.verifyReadback(context.Background(), c)
	if err != nil || !bytes.Equal(handle.Content, f.journal.target.Content) || handle.Descriptor.Generation != 124 {
		t.Fatal("readback", err)
	}
	if _, err := os.Stat(f.journal.path("readback")); err != nil {
		t.Fatal("durable readback missing", err)
	}
	lines := commandLog(t, sdk)
	pinned := objectURL(f.journal.target.Bucket, f.journal.target.Object) + "#124"
	found := false
	for _, line := range lines {
		if strings.HasPrefix(line, "storage cat ") {
			found = true
			if !strings.Contains(line, pinned) || !strings.Contains(line, "--account="+f.journal.target.Approval.Scope().Account) || !strings.Contains(line, "--project="+f.journal.target.Approval.Scope().Project) {
				t.Fatal("unpinned media read", line)
			}
		}
	}
	if !found {
		t.Fatal("no independent media read")
	}
	raw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	metadataCalls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(metadataCalls) != 2 {
		t.Fatal("metadata read count", len(metadataCalls))
	}
	for _, line := range metadataCalls {
		var target sdkRecordReadTarget
		if json.Unmarshal([]byte(line), &target) != nil || target.Account != f.journal.target.Approval.Scope().Account || target.Project != f.journal.target.Approval.Scope().Project || target.Bucket != f.journal.target.Bucket || target.Object != f.journal.target.Object || target.Mode != "get" {
			t.Fatal("foreign metadata read", line)
		}
	}
	if _, err := f.journal.verifyReadback(context.Background(), c); err == nil {
		t.Fatal("readback replayed")
	}
	if got := len(commandLog(t, sdk)); got != len(lines) {
		t.Fatal("replay reached provider")
	}
}

func TestDeploymentPolicyReadbackRejectsAmbiguousEvidence(t *testing.T) {
	for _, mode := range []string{"replacement", "metadata-change", "checksum", "wrong-name", "wrong-bucket", "missing-meta", "media-corruption", "tamper", "denied", "project-change", "expired", "rollback", "expires-during-read", "rollback-during-read", "canceled", "foreign-client", "missing-submission"} {
		t.Run(mode, func(t *testing.T) {
			f, c, sdk, _ := policyReadbackFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "expired":
				c.clock = func() time.Time { return f.now.Add(time.Minute) }
			case "rollback":
				c.clock = func() time.Time { return f.now.Add(-time.Second) }
			case "expires-during-read", "rollback-during-read":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls >= 4 {
						if mode == "expires-during-read" {
							return f.now.Add(time.Minute)
						}
						return f.now.Add(-time.Second)
					}
					return f.now
				}
			case "canceled":
				cancel()
			case "foreign-client":
				c, _ = testReadClient(t, "valid", 5*time.Second)
			case "missing-submission":
				f.journal.submitted = nil
			}
			handle, err := f.journal.verifyReadback(ctx, c)
			if err == nil || len(handle.Content) != 0 || handle.Descriptor.Generation != 0 {
				t.Fatal("invalid readback accepted", err)
			}
			if _, err := os.Stat(f.journal.path("readback")); !os.IsNotExist(err) {
				t.Fatal("invalid durable verification", err)
			}
			before := len(commandLog(t, sdk))
			if _, err := f.journal.verifyReadback(context.Background(), c); err == nil {
				t.Fatal("failed observation replayed")
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("replay performed provider reads")
			}
		})
	}
}
