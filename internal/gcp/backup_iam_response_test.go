// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
)

func backupIAMResponseFixture(t *testing.T, r BackupDenyRequest) map[string]any {
	t.Helper()
	target, err := backupTarget(r)
	if err != nil {
		t.Fatal(err)
	}
	w := backupIAMFixture(r)
	w["kind"] = "storage#policy"
	w["resourceId"] = "projects/_/buckets/" + target.bucket
	w["version"] = 1
	return w
}

func TestBackupIAMResponseMatchesSDKReadback(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		r := backupDenyFixture(t, class)
		wantEtag, wantHash, err := compareBackupIAM(backupBucketJSON(t, backupIAMFixture(r)), r)
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range []int{1, 3} {
			w := backupIAMResponseFixture(t, r)
			w["version"] = version
			raw := backupBucketJSON(t, w)
			etag, hash, err := compareBackupIAMResponse(raw, r)
			if err != nil || etag != wantEtag || hash != wantHash {
				t.Fatal("storage response did not match bindings/etag SDK readback", class, version, err)
			}
			if _, _, err := compareBackupIAM(raw, r); err == nil {
				t.Fatal("read-only policy parser accepted a mutation response envelope")
			}
		}
	}
}

func TestBackupIAMResponseRejectsWrongTargetAndPolicy(t *testing.T) {
	for _, fault := range []string{"wrong kind", "missing kind", "null kind", "wrong bucket", "missing resource", "null resource", "missing version", "null version", "invalid version", "unknown", "case", "extra writer", "condition"} {
		t.Run(fault, func(t *testing.T) {
			r := backupDenyFixture(t, BackupHome)
			w := backupIAMResponseFixture(t, r)
			switch fault {
			case "wrong kind":
				w["kind"] = "compute#policy"
			case "missing kind":
				delete(w, "kind")
			case "null kind":
				w["kind"] = nil
			case "wrong bucket":
				w["resourceId"] = "projects/_/buckets/other-example-bucket"
			case "missing resource":
				delete(w, "resourceId")
			case "null resource":
				w["resourceId"] = nil
			case "missing version":
				delete(w, "version")
			case "null version":
				w["version"] = nil
			case "invalid version":
				w["version"] = 4
			case "unknown":
				w["newCapability"] = true
			case "case":
				w["Kind"] = w["kind"]
				delete(w, "kind")
			case "extra writer":
				w["bindings"].([]any)[0].(map[string]any)["members"] = []any{"serviceAccount:" + r.Writer.Email, "user:other@example.invalid"}
			case "condition":
				w["bindings"].([]any)[0].(map[string]any)["condition"] = map[string]any{"expression": "true"}
			}
			if etag, hash, err := compareBackupIAMResponse(backupBucketJSON(t, w), r); err == nil || etag != "" || hash != "" {
				t.Fatal("invalid response returned accepted policy evidence")
			}
		})
	}
}

func TestBackupIAMResponseRejectsAmbiguousJSON(t *testing.T) {
	r := backupDenyFixture(t, BackupHome)
	raw := string(backupBucketJSON(t, backupIAMResponseFixture(t, r)))
	for _, bad := range []string{"null", raw + " {}", strings.Repeat(" ", 64<<10) + raw, strings.Replace(raw, `"kind":`, `"kind":"storage#policy","kind":`, 1), strings.Replace(raw, `"role":`, `"role":"roles/storage.admin","role":`, 1)} {
		if etag, hash, err := compareBackupIAMResponse([]byte(bad), r); err == nil || etag != "" || hash != "" {
			t.Fatal("ambiguous response returned policy evidence")
		}
	}
}
