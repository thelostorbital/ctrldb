// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGoogleBackupConfigurationMetadata(t *testing.T) {
	for _, fault := range []string{"none", "home replacement", "DR replacement", "home metadata drift", "DR metadata drift", "home alias", "DR absent", "home forbidden", "home quota", "DR unavailable", "home IAM drift", "DR writer replaced", "audit missing", "expired", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			// Home, DR and audit reads arrive at once; the fake's counters
			// and clock are shared, so it answers one request at a time.
			var fakeMu sync.Mutex
			c.clock = func() time.Time {
				fakeMu.Lock()
				defer fakeMu.Unlock()
				return now
			}
			configuration := backupConfigurationFixture(t, sdk)
			fixture := func(key string) []byte {
				raw, err := os.ReadFile(filepath.Join(sdk, "responses", key))
				if err != nil {
					t.Fatal("fixture", key, err)
				}
				return raw
			}
			var expected BackupConfigurationObservation
			if fault == "none" {
				var err error
				expected, err = c.ObserveBackupConfiguration(context.Background(), "operator@example.invalid", configuration)
				if err != nil {
					t.Fatal("legacy configuration", err)
				}
			}
			if fault == "home IAM drift" {
				policy := backupIAMFixture(configuration.Home)
				first := string(backupBucketJSON(t, policy))
				policy["etag"] = "changed-etag"
				scriptResponseSequence(t, sdk, "storage_buckets_get-iam-policy_gs:__"+configuration.HomeBucket.Identity.Name, first, string(backupBucketJSON(t, policy)))
			}
			user, _ := json.Marshal(map[string]any{"email": "operator@example.invalid", "verified_email": true})
			reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := reader.base
			bucketCalls := map[string]int{}
			writerCalls := map[string]int{}
			policyCalls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				fakeMu.Lock()
				defer fakeMu.Unlock()
				response := func(raw []byte, status int) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
				}
				for i, desired := range []BackupDenyRequest{configuration.Home, configuration.DR} {
					original := configuration.HomeBucket
					if i == 1 {
						original = configuration.DRBucket
					}
					bucket := original.Identity.Name
					if req.URL.Host == "storage.googleapis.com" && req.URL.Path == "/storage/v1/b/"+bucket {
						bucketCalls[bucket]++
						if bucketCalls[bucket] > 2 || req.Method != "GET" || req.URL.Query().Get("fields") != bucketMetadataFields() {
							t.Fatal("bucket scope or replay")
						}
						raw := fixture("storage_buckets_describe_gs:__" + bucket)
						status := 200
						if (fault == "home replacement" && i == 0 || fault == "DR replacement" && i == 1) && bucketCalls[bucket] == 2 {
							raw = bytes.Replace(raw, []byte(`"generation":"1234567890123456"`), []byte(`"generation":"1234567890123457"`), 1)
						}
						if (fault == "home metadata drift" && i == 0 || fault == "DR metadata drift" && i == 1) && bucketCalls[bucket] == 2 {
							raw = bytes.Replace(raw, []byte(`"metageneration":"3"`), []byte(`"metageneration":"4"`), 1)
						}
						switch {
						case fault == "home alias" && i == 0:
							raw = bytes.Replace(raw, []byte(`"generation":`), []byte(`"Generation":`), 1)
						case fault == "home forbidden" && i == 0:
							status = 403
						case fault == "home quota" && i == 0:
							status = 429
						case fault == "DR absent" && i == 1:
							status = 404
						case fault == "DR unavailable" && i == 1:
							status = 503
						case fault == "expired":
							now = now.Add(time.Hour)
						}
						return response(raw, status)
					}
					if req.URL.Host == "storage.googleapis.com" && req.URL.Path == "/storage/v1/b/"+bucket+"/iam" {
						// The scripted policy, including any drift sequence, as the SDK served it.
						raw, status := compositeScriptedStatus(&storageFactorySDKState{SDK: sdk}, "storage_buckets_get-iam-policy_gs:__"+bucket)
						return response(raw, status)
					}
					if req.URL.Host == "iam.googleapis.com" && req.URL.Path == "/v1/projects/example-project/serviceAccounts/"+desired.Writer.Email {
						writerCalls[desired.Writer.Email]++
						writer := desired.Writer
						if fault == "DR writer replaced" && i == 1 && writerCalls[desired.Writer.Email] == 2 {
							writer.UniqueID = "323456789012345678901"
						}
						raw, _ := json.Marshal(writer)
						return response(raw, 200)
					}
					if req.URL.Host == "iam.googleapis.com" && req.URL.Path == "/v1/projects/example-project/serviceAccounts/"+desired.Writer.Email+"/keys" {
						return response([]byte(`{}`), 200)
					}
					if req.URL.Host == "iam.googleapis.com" && strings.HasPrefix(req.URL.Path, "/v2/") && strings.HasSuffix(req.URL.Path, "/"+desired.PolicyID) {
						policyCalls++
						return response(fixture("iam_policies_get_"+desired.PolicyID), 200)
					}
					if req.URL.Path == "/v3/"+desired.TagKeyID {
						return response(fixture("resource-manager_tags_keys_describe_"+strings.ReplaceAll(desired.TagKeyID, "/", "_")), 200)
					}
					if req.URL.Path == "/v3/"+desired.TagValueID {
						return response(fixture("resource-manager_tags_values_describe_"+strings.ReplaceAll(desired.TagValueID, "/", "_")), 200)
					}
					parent := "//storage.googleapis.com/projects/_/buckets/" + bucket
					if req.URL.Path == "/v3/tagBindings" && req.URL.Query().Get("parent") == parent {
						raw, _ := json.Marshal(map[string]any{"tagBindings": []map[string]string{{"parent": parent, "name": "tagBindings/" + url.PathEscape(parent) + "/" + desired.TagValueID, "tagValue": desired.TagValueID}}})
						return response(raw, 200)
					}
				}
				switch req.URL.Path {
				case "/v1/projects/example-project:getAncestry":
					return response([]byte(`{"ancestor":[{"resourceId":{"id":"example-project","type":"project"}}]}`), 200)
				case "/v1/projects/example-project:getIamPolicy":
					raw := backupAuditComplete
					if fault == "audit missing" {
						raw = backupAuditEmpty
					}
					return response([]byte(raw), 200)
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			before := len(commandLog(t, sdk))
			got, err := c.ObserveBackupConfiguration(ctx, "operator@example.invalid", configuration)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.JSON(), expected.JSON()) || got.SHA256() != expected.SHA256() || got.ObservedAt() != expected.ObservedAt() {
					t.Fatal("combined configuration changed", err)
				}
				if bucketCalls[configuration.HomeBucket.Identity.Name] != 2 || bucketCalls[configuration.DRBucket.Identity.Name] != 2 || policyCalls != 4 {
					t.Fatal("lost paired observations")
				}
			} else if err == nil || len(got.JSON()) != 0 || got.SHA256() != "" || !got.ObservedAt().IsZero() {
				t.Fatal("unsafe or partial configuration", fault)
			}
			if fault == "canceled" && len(bucketCalls) != 0 {
				t.Fatal("canceled request dispatched")
			}
			if strings.HasPrefix(fault, "home ") && (fault == "home alias" || fault == "home forbidden" || fault == "home quota") && bucketCalls[configuration.HomeBucket.Identity.Name] != 1 {
				t.Fatal("failed observation replayed")
			}
			for _, command := range commandLog(t, sdk)[before:] {
				if strings.Contains(command, "storage buckets describe") || strings.Contains(command, " create ") || strings.Contains(command, " delete ") || strings.Contains(command, " update ") || strings.Contains(command, " set-iam-policy ") {
					t.Fatal("legacy metadata or mutation dispatched")
				}
			}
		})
	}
}
