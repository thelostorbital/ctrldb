// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleBackupPITRBucketMetadata(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "drift", "alias", "forbidden", "absent", "quota", "unavailable", "expired", "canceled", "final identity", "object drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			c.evidenceTTL = time.Minute
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			r, bucket, wire := backupBucketFixture(t, BackupHome)
			r.ProjectNumber = "123456789"
			wire["projectNumber"] = r.ProjectNumber
			now := bucket.TimeCreated.Add(time.Minute)
			binding := now
			c.clock = func() time.Time { return now }
			name := "pitr/selected.oplog.s2"
			object := map[string]any{"bucket": bucket.Identity.Name, "name": name, "generation": "1234567890123456", "metageneration": "1", "size": "128", "crc32c": pitrTestCRC([]byte(strings.Repeat("x", 128))), "timeCreated": now.Format(time.RFC3339Nano), "updated": now.Format(time.RFC3339Nano)}
			key := "storage_objects_describe_gs:__" + strings.ReplaceAll(bucket.Identity.Name+"/"+name, "/", "_")
			raw := backupBucketJSON(t, wire)
			scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+bucket.Identity.Name, string(raw), 0)
			scriptResponse(t, sdk, key, string(backupBucketJSON(t, object)), 0)
			var expected BackupPITRObjectObservation
			if fault == "none" {
				var err error
				expected, err = c.observeBackupPITRSelectedObject(context.Background(), "operator@example.invalid", r, bucket, name, 128, binding)
				if err != nil {
					t.Fatal("legacy observation", err)
				}
			}
			if fault == "object drift" {
				first := string(backupBucketJSON(t, object))
				object["generation"] = "1234567890123457"
				scriptResponseSequence(t, sdk, key, first, string(backupBucketJSON(t, object)))
			}
			before := len(commandLog(t, sdk))
			reader, _ := identityReaderFixture(t, `{"email":"operator@example.invalid","verified_email":true}`, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			// Object metadata reads go to the official client too; serve them
			// from the scripted fixture through the emulation (logged as before).
			objects := &gcloudEmulation{t: t, config: sdk}
			objects.register()
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(body []byte, status int) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
				}
				if req.URL.Host == "storage.googleapis.com" && strings.HasPrefix(req.URL.Path, "/storage/v1/b/"+bucket.Identity.Name+"/o/") {
					return objects.RoundTrip(req)
				}
				if req.URL.Host == "storage.googleapis.com" && req.URL.Path == "/storage/v1/b/"+bucket.Identity.Name {
					calls++
					if calls > 2 || req.Method != "GET" || req.URL.Query().Get("fields") != bucketMetadataFields() {
						t.Fatal("scope or replay")
					}
					objects := 0
					for _, cmd := range commandLog(t, sdk)[before:] {
						if strings.Contains(cmd, "storage objects describe ") {
							objects++
						}
					}
					if calls == 1 && objects != 0 || calls == 2 && objects != 2 {
						t.Fatal("lost bucket/object bracket", calls, objects)
					}
					body := raw
					status := 200
					switch fault {
					case "replacement":
						if calls == 2 {
							body = bytes.Replace(body, []byte(`"generation":"1234567890123456"`), []byte(`"generation":"1234567890123457"`), 1)
						}
					case "drift":
						if calls == 2 {
							body = bytes.Replace(body, []byte(`"metageneration":"3"`), []byte(`"metageneration":"4"`), 1)
						}
					case "alias":
						body = bytes.Replace(body, []byte(`"generation":`), []byte(`"Generation":`), 1)
					case "forbidden":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "expired":
						now = now.Add(time.Minute)
					}
					return response(body, status)
				}
				if fault == "final identity" && calls == 2 && req.URL.Path == "/v1/projects/example-project" {
					return response([]byte(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321")), 200)
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeBackupPITRSelectedObject(ctx, "operator@example.invalid", r, bucket, name, 128, binding)
			if fault == "none" {
				if err != nil || got != expected || calls != 2 {
					t.Fatal("observation changed", err)
				}
			} else if err == nil || got != (BackupPITRObjectObservation{}) {
				t.Fatal("unsafe or partial observation", fault)
			}
			if fault == "canceled" && calls != 0 {
				t.Fatal("canceled request dispatched")
			}
			switch fault {
			case "alias", "forbidden", "absent", "quota", "unavailable", "expired":
				if calls != 1 {
					t.Fatal("failed read replayed")
				}
			}
			for _, cmd := range commandLog(t, sdk)[before:] {
				if !strings.Contains(cmd, "storage objects describe ") && cmd != "info --format=json(basic.python_location,basic.version,installation.sdk_root) --quiet --verbosity=error" {
					t.Fatal("unexpected legacy command")
				}
			}
		})
	}
}
