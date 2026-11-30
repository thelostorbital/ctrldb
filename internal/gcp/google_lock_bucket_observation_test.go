// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGoogleLockBucketObservation(t *testing.T) {
	for _, mode := range []string{"absent", "released", "held-expired", "appeared", "disappeared", "replaced", "bucket-replaced", "bucket-settings", "foreign-project", "expired-access", "foreign-environment", "metadata-alias", "metadata-null", "future-object", "object-before-bucket", "corrupt", "denied", "rollback", "expires-during-read", "canceled", "missing-approval", "missing-access", "identity-drift", "legacy-held", "legacy-released", "guard-valid", "guard-denied", "guard-missing", "guard-drift", "guard-unbound", "guard-tampered", "labels-drift", "labels-alias", "bucket-forbidden", "bucket-absent", "bucket-quota", "bucket-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			// Runtime discovery selects the config's dispatcher; the lock fixture
			// keeps its state beside its own interpreter.
			python := fixtureInterpreter(t, sdk)
			valid := mode == "absent" || mode == "released" || mode == "held-expired" || mode == "guard-valid"
			beforeMetadata, err := os.ReadFile(python + ".before")
			if err != nil {
				t.Fatal(err)
			}
			afterMetadata, err := os.ReadFile(python + ".after")
			if err != nil {
				t.Fatal(err)
			}
			bucketKey := "storage_buckets_describe_gs:__" + access.original.Identity.Name
			raw, err := os.ReadFile(filepath.Join(sdk, "responses", bucketKey))
			if err != nil {
				t.Fatal(err)
			}
			after := string(raw)
			switch mode {
			case "bucket-replaced":
				after = strings.ReplaceAll(after, "1234567890123456", "1234567890123457")
			case "bucket-settings", "labels-drift":
				var wire map[string]any
				if json.Unmarshal(raw, &wire) != nil {
					t.Fatal("bucket fixture")
				}
				if mode == "bucket-settings" {
					wire["metageneration"] = "7"
				} else {
					wire["labels"] = map[string]string{"ctrldb-review": "foreign"}
				}
				after = string(backupBucketJSON(t, wire))
			case "labels-alias":
				after = strings.Replace(after, `"labels":`, `"Labels":`, 1)
			}
			// The baseline is the same observation served by the fixture
			// provider through the emulated official clients.
			var baseline deploymentLockObservation
			if valid {
				baseline, err = c.observeDeploymentLock(context.Background(), runtime, a, access)
				if err != nil {
					t.Fatal("fixture baseline", err)
				}
			}
			sdkInfo, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": runtime.root}})
			scriptResponse(t, sdk, "info", string(sdkInfo), 0)
			runtime, err = discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
			if err != nil {
				t.Fatal(err)
			}
			user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
			reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := reader.base
			buckets, guards, metadata, media := 0, 0, 0, 0
			start := len(commandLog(t, sdk))
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(body string, status int) (*http.Response, error) {
					return inheritedRoleHTTPResponse(req, body, status), nil
				}
				switch req.URL.Host {
				case "storage.googleapis.com":
					if req.URL.Query().Get("alt") == "media" {
						media++
						name, _ := control.LockObjectName(a.Scope().Environment)
						generation := req.URL.Query().Get("generation")
						content, err := os.ReadFile(filepath.Join(sdk, "responses", "storage_cat_"+strings.ReplaceAll(objectURL(access.original.Identity.Name, name.String())+"#"+generation, "/", "_")))
						if media > 1 || metadata != 1 || buckets != 1 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name+"/o/"+name.String() || generation == "" || len(req.URL.Query()) != 3 || req.Header.Get("Accept-Encoding") != "identity" || err != nil {
							t.Fatal("unbound current object media", err)
						}
						return response(string(content), 200)
					}
					if strings.Contains(req.URL.Path, "/o/") {
						metadata++
						name, _ := control.LockObjectName(a.Scope().Environment)
						if metadata > 2 || buckets != 1 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name+"/o/"+name.String() || req.URL.Query().Get("fields") != recordMetadataFields {
							t.Fatal("unbound current object metadata")
						}
						cats := media + strings.Count(strings.Join(commandLog(t, sdk)[start:], "\n"), "storage cat ")
						expectedCats := 0
						if metadata == 2 && strings.TrimSpace(string(beforeMetadata)) != "[]" {
							expectedCats = 1
						}
						if cats != expectedCats {
							t.Fatal("lost generation-pinned media bracket")
						}
						selected := beforeMetadata
						if metadata == 2 {
							selected = afterMetadata
						}
						body, status := recordMetadataProviderFixture(t, selected)
						if mode == "denied" {
							status = 403
						}
						return response(body, status)
					}
					buckets++
					if buckets > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
						t.Fatal("unbound bucket request")
					}
					calls := strings.Join(commandLog(t, sdk)[start:], "\n")
					cats := media + strings.Count(calls, "storage cat ")
					expectedCats := 1
					if mode == "absent" {
						expectedCats = 0
					}
					if buckets == 1 && (metadata != 0 || cats != 0) || buckets == 2 && (metadata != 2 || cats != expectedCats) {
						t.Fatal("lost object read bracket", buckets, metadata, cats)
					}
					body, status := string(raw), 200
					if buckets == 2 {
						body = after
					}
					switch mode {
					case "bucket-forbidden":
						status = 403
					case "bucket-absent":
						status = 404
					case "bucket-quota":
						status = 429
					case "bucket-unavailable":
						status = 503
					}
					return response(body, status)
				case "iam.googleapis.com":
					guards++
					if guards > 2 || req.Method != "GET" || req.URL.Path != "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F"+access.guard.ProjectNumber+"/denypolicies/"+access.guard.PolicyID {
						t.Fatal("unbound guard request")
					}
					body, status := string(access.guard.Original), 200
					if mode == "guard-denied" {
						status = 403
					}
					if mode == "guard-missing" {
						status = 404
					}
					if mode == "guard-drift" && guards == 2 {
						body = strings.Replace(body, "original-policy-uid", "replacement-policy-uid", 1)
					}
					return response(body, status)
				}
				if mode == "identity-drift" && buckets == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
					return response(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200)
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "rollback":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			case "expires-during-read":
				c.clock = func() time.Time {
					if metadata > 0 {
						return access.validUntil
					}
					return fixedClock()
				}
			case "canceled":
				cancel()
			case "missing-approval":
				a = control.DeploymentApproval{}
			case "missing-access":
				access = deploymentControlAccess{}
			case "guard-unbound":
				access.guardSHA256 = ""
			case "guard-tampered":
				access.guard.Original = []byte(strings.ReplaceAll(string(access.guard.Original), "YWJj", "ZGVm"))
			}
			got, err := c.observeDeploymentLock(ctx, runtime, a, access)
			if valid {
				if err != nil || !bytes.Equal(got.document, baseline.document) || got.validUntil != baseline.validUntil || got.exists != baseline.exists || buckets != 2 {
					t.Fatal("canonical lock observation changed", err)
				}
				if mode == "held-expired" && (got.handle.Record.State != control.LockStateHeld || !got.handle.Record.LeaseUntil.Before(fixedClock())) {
					t.Fatal("expired held lock treated as released")
				}
				if mode == "guard-valid" && guards != 2 {
					t.Fatal("guard bracket lost")
				}
			} else if err == nil || got.exists || len(got.document) != 0 || len(got.handle.Bytes) != 0 {
				t.Fatal("unsafe lock observation", mode)
			}
			calls := commandLog(t, sdk)[start:]
			if mode == "canceled" || mode == "missing-approval" || mode == "missing-access" || mode == "expired-access" || mode == "rollback" || mode == "guard-unbound" || mode == "guard-tampered" {
				if buckets != 0 || guards != 0 || len(calls) != 0 {
					t.Fatal("invalid input dispatched")
				}
			}
			if mode == "bucket-forbidden" || mode == "bucket-absent" || mode == "bucket-quota" || mode == "bucket-unavailable" {
				if buckets != 1 {
					t.Fatal("failed bucket read replayed")
				}
			}
			for _, cmd := range calls {
				if strings.HasPrefix(cmd, "storage cat ") {
					if !strings.Contains(cmd, "#124") {
						t.Fatal("unpinned media")
					}
					continue
				}
				if cmd != "info --format=json(basic.python_location,basic.version,installation.sdk_root) --quiet --verbosity=error" {
					t.Fatal("legacy cloud API or mutation dispatched")
				}
			}
		})
	}
}
