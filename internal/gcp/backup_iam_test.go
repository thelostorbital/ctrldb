// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func backupIAMFixture(r BackupDenyRequest) map[string]any {
	transfer := "serviceAccount:ctrldb-transfer@example-project.iam.gserviceaccount.com"
	readers := []any{"group:database-viewers@example.com"}
	if r.Class == BackupHome {
		readers = append(readers, transfer)
	}
	// Viewers also read bucket metadata (live attempt 106).
	metadata := []any{"group:database-viewers@example.com", transfer}
	// Cloud Storage policy etags are base64, as the service returns them.
	return map[string]any{"etag": "CAE=", "bindings": []any{
		map[string]any{"role": "roles/storage.objectUser", "members": []any{"serviceAccount:" + r.Writer.Email}},
		map[string]any{"role": "roles/storage.objectViewer", "members": readers},
		map[string]any{"role": "roles/storage.legacyBucketReader", "members": metadata},
	}}
}

func TestBackupIAMExactWritersAndViewers(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		r := backupDenyFixture(t, class)
		w := backupIAMFixture(r)
		etag, hash, err := compareBackupIAM(backupBucketJSON(t, w), r)
		if err != nil || etag != "CAE=" || hash == "" {
			t.Fatal("valid IAM refused", class, err)
		}
		bindings := w["bindings"].([]any)
		bindings[0], bindings[1] = bindings[1], bindings[0]
		_, reordered, err := compareBackupIAM(backupBucketJSON(t, w), r)
		if err != nil || reordered != hash {
			t.Fatal("binding order changed semantics")
		}
	}
	for _, fault := range []string{"extra writer", "wrong writer", "convenience", "public", "conditional", "duplicate role", "duplicate viewer", "missing writer", "bucket admin", "vm reader on dr", "unknown", "case", "null version", "bad version", "missing etag", "viewer without metadata read", "extra metadata reader"} {
		t.Run(fault, func(t *testing.T) {
			r := backupDenyFixture(t, BackupDR)
			w := backupIAMFixture(r)
			bindings := w["bindings"].([]any)
			writer := bindings[0].(map[string]any)
			viewer := bindings[1].(map[string]any)
			switch fault {
			case "extra writer":
				writer["members"] = []any{"serviceAccount:" + r.Writer.Email, "user:extra@example.invalid"}
			case "wrong writer":
				writer["members"] = []any{"serviceAccount:" + r.Configuration.HostServiceAccount()}
			case "convenience":
				viewer["members"] = []any{"projectViewer:example-project"}
			case "public":
				viewer["members"] = []any{"allUsers"}
			case "conditional":
				writer["condition"] = map[string]any{"expression": "true"}
			case "duplicate role":
				w["bindings"] = append(bindings, writer)
			case "duplicate viewer":
				viewer["members"] = []any{"group:database-viewers@example.com", "group:database-viewers@example.com"}
			case "missing writer":
				w["bindings"] = bindings[1:]
			case "bucket admin":
				writer["role"] = "roles/storage.admin"
			case "vm reader on dr":
				viewer["members"] = []any{"serviceAccount:" + r.Configuration.HostServiceAccount()}
			case "unknown":
				w["newCapability"] = true
			case "case":
				w["Bindings"] = w["bindings"]
				delete(w, "bindings")
			case "null version":
				w["version"] = nil
			case "bad version":
				w["version"] = 0
			case "missing etag":
				delete(w, "etag")
			case "viewer without metadata read":
				bindings[2].(map[string]any)["members"] = []any{"serviceAccount:ctrldb-transfer@example-project.iam.gserviceaccount.com"}
			case "extra metadata reader":
				bindings[2].(map[string]any)["members"] = []any{"group:database-viewers@example.com", "serviceAccount:ctrldb-transfer@example-project.iam.gserviceaccount.com", "user:extra@example.invalid"}
			}
			if etag, hash, err := compareBackupIAM(backupBucketJSON(t, w), r); err == nil || etag != "" || hash != "" {
				t.Fatal("unsafe IAM accepted")
			}
		})
	}
}

func TestBackupIAMRejectsUnsafeManifestViewers(t *testing.T) {
	for _, member := range []string{"allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all", "projectViewer:example-project", "serviceAccount:ctrldb-vm@example-project.iam.gserviceaccount.com"} {
		r := backupDenyFixture(t, BackupDR)
		if strings.HasPrefix(member, "serviceAccount:") {
			member = "serviceAccount:" + r.Configuration.HostServiceAccount()
		}
		r.Configuration = backupDenyManifest(t, r.Configuration, func(p map[string]any) { p["protection"].(map[string]any)["viewers"] = []any{member} })
		w := backupIAMFixture(r)
		w["bindings"].([]any)[1].(map[string]any)["members"] = []any{member}
		if _, _, err := compareBackupIAM(backupBucketJSON(t, w), r); err == nil {
			t.Fatal("unsafe declared viewer accepted")
		}
	}
}

func TestBackupIAMReadBracketsBucketAndPolicy(t *testing.T) {
	for _, fault := range []string{"none", "bucket replacement", "policy drift", "permission denied"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			r, original, bucket := backupBucketFixture(t, BackupDR)
			r.ProjectNumber = "123456789"
			bucket["projectNumber"] = r.ProjectNumber
			key := "storage_buckets_describe_gs:__" + original.Identity.Name
			encoded := string(backupBucketJSON(t, bucket))
			if fault == "bucket replacement" {
				bucket["generation"] = "1234567890123457"
				scriptResponseSequence(t, sdk, key, encoded, encoded, string(backupBucketJSON(t, bucket)))
			} else {
				scriptResponse(t, sdk, key, encoded, 0)
			}
			policy := backupIAMFixture(r)
			first := string(backupBucketJSON(t, policy))
			key = "storage_buckets_get-iam-policy_gs:__" + original.Identity.Name
			if fault == "policy drift" {
				policy["etag"] = "CAI="
				scriptResponseSequence(t, sdk, key, first, string(backupBucketJSON(t, policy)))
			} else {
				exitCode := 0
				if fault == "permission denied" {
					exitCode = 1
				}
				scriptResponse(t, sdk, key, first, exitCode)
			}
			got, err := client.ObserveBackupIAM(context.Background(), "operator@example.invalid", r, original)
			if (err == nil) != (fault == "none") {
				t.Fatal("IAM observation mismatch", fault, err)
			}
			if fault != "none" && got != (BackupIAMObservation{}) {
				t.Fatal("failure returned evidence")
			}
			if fault == "none" && (got.Bucket.Original != original || got.ObservedAt != now || got.PolicySHA256 == "") {
				t.Fatal("lost original identity or evidence age")
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
				if strings.Contains(string(commands), verb) {
					t.Fatal("read-only path mutated infrastructure")
				}
			}
			if fault == "none" && (strings.Count(string(commands), "storage buckets describe ") != 4 || strings.Count(string(commands), "storage buckets get-iam-policy ") != 2) {
				t.Fatal("missing original bucket and policy bracket")
			}
		})
	}
}

func TestBackupIAMRejectsDuplicateJSON(t *testing.T) {
	r := backupDenyFixture(t, BackupHome)
	data, err := json.Marshal(backupIAMFixture(r))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"null", string(data) + " {}", strings.Replace(string(data), `"etag":`, `"etag":"duplicate","etag":`, 1)} {
		if _, _, err := compareBackupIAM([]byte(raw), r); err == nil {
			t.Fatal("ambiguous policy accepted")
		}
	}
}

func TestBackupIAMNoReadersAndExplicitVersion(t *testing.T) {
	r := backupDenyFixture(t, BackupDR)
	r.Configuration = backupDenyManifest(t, r.Configuration, func(p map[string]any) { p["protection"].(map[string]any)["viewers"] = []any{} })
	w := backupIAMFixture(r)
	bindings := w["bindings"].([]any)
	// With no viewers, only the transfer identity reads bucket metadata.
	bindings[2].(map[string]any)["members"] = []any{"serviceAccount:ctrldb-transfer@example-project.iam.gserviceaccount.com"}
	w["bindings"] = []any{bindings[0], bindings[2]}
	for _, version := range []int{1, 3} {
		w["version"] = version
		if _, hash, err := compareBackupIAM(backupBucketJSON(t, w), r); err != nil || hash == "" {
			t.Fatal("valid writer-only policy refused", err)
		}
	}
}

func TestBackupTransferRequiresSourceReadAndMetadataOnly(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, fault := range []string{"none", "missing metadata", "metadata writer", "extra metadata principal", "missing source reader"} {
			if fault == "missing source reader" && class != BackupHome {
				continue
			}
			r := backupDenyFixture(t, class)
			w := backupIAMFixture(r)
			bindings := w["bindings"].([]any)
			switch fault {
			case "missing metadata":
				w["bindings"] = bindings[:2]
			case "metadata writer":
				bindings[2].(map[string]any)["role"] = "roles/storage.legacyBucketWriter"
			case "extra metadata principal":
				bindings[2].(map[string]any)["members"] = []any{"serviceAccount:ctrldb-transfer@example-project.iam.gserviceaccount.com", "user:extra@example.invalid"}
			case "missing source reader":
				bindings[1].(map[string]any)["members"] = []any{"group:database-viewers@example.com"}
			}
			_, _, err := compareBackupIAM(backupBucketJSON(t, w), r)
			if (err == nil) != (fault == "none") {
				t.Fatal("transfer access mismatch", class, fault, err)
			}
		}
	}
}
