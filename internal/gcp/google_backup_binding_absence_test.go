// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestBackupBindingAbsencePreservesTargetAndFreshness(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, native := range []bool{false, true} {
			for _, fault := range []string{"none", "binding arrived", "bucket replacement", "foreign parent", "malformed", "canceled"} {
				t.Run(class+"/"+map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
					c, sdk := testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
					c.clock = func() time.Time { return time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC) }
					c.reuseIdentities()
					desired, bucket, wire := backupBucketFixture(t, class)
					desired.ProjectNumber, wire["projectNumber"] = "123456789", "123456789"
					if fault == "bucket replacement" {
						wire["generation"] = "1234567890123457"
					}
					scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+bucket.Identity.Name, string(backupBucketJSON(t, wire)), 0)
					writer, kind := "host-identity", "backup-tag-binding"
					if class == BackupDR {
						writer, kind = "transfer-identity", "dr-backup-tag-binding"
					}
					p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{configuration: desired.Configuration, number: desired.ProjectNumber, tagKey: desired.TagKeyID, tagValues: map[string]string{class: desired.TagValueID}, buckets: map[string]control.BucketDescriptor{class: bucket}, iam: map[string]string{class: "fictional-etag"}}, identities: map[string]provisionedIdentityWire{writer: {IAMServiceAccountObservation: desired.Writer}}}
					common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
					target := googleTagBindingsTarget{ancestryIdentity(), bucket.Identity.Name, bucket.Identity.Location}
					rows := "[]"
					if fault == "malformed" {
						rows = "null"
					}
					key := "resource-manager_tags_bindings_list"
					scriptParentResponse(t, sdk, key, target.parent(), rows)
					calls := 0
					if native {
						r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
						base := r.base
						r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
							if req.URL.Host == "storage.googleapis.com" && req.URL.Path == "/storage/v1/b/"+bucket.Identity.Name {
								if req.Method != "GET" || req.URL.Query().Get("fields") != bucketMetadataFields() {
									t.Fatal("unbound bucket read")
								}
								return inheritedRoleHTTPResponse(req, string(backupBucketJSON(t, wire)), 200), nil
							}
							if req.URL.Path != "/v3/tagBindings" {
								return base.RoundTrip(req)
							}
							calls++
							if req.Method != "GET" || req.URL.Host != target.host() || req.URL.Query().Get("parent") != target.parent() {
								t.Fatal("unbound regional binding read")
							}
							return inheritedRoleHTTPResponse(req, `{"tagBindings":`+rows+`}`, 200), nil
						})
						c.googleIdentity = r
					}
					body := provision.BackupTagBindingBody{Class: class, Parent: target.parent(), Location: target.Location}
					if fault == "foreign parent" {
						body.Parent += "-foreign"
					}
					raw, _ := json.Marshal(body)
					request := provision.ResourceCreationRequest{ResourceID: kind, Body: raw}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if fault == "canceled" {
						cancel()
					}
					var planned sdkBackupStorageTarget
					err := p.prepareBackupTarget(ctx, common, request, class, 0, &planned)
					if fault != "none" && fault != "binding arrived" {
						if err == nil || len(planned.Body) != 0 {
							t.Fatal("unsafe binding preparation")
						}
						if native && fault != "malformed" && calls != 0 {
							t.Fatal("binding read before prerequisite check")
						}
					} else {
						want, _ := json.Marshal(struct {
							Parent   string `json:"parent"`
							TagValue string `json:"tagValue"`
						}{target.parent(), desired.TagValueID})
						if err != nil || string(planned.Body) != string(want) || planned.Location != target.Location {
							t.Fatal("binding target changed", err)
						}
						if fault == "binding arrived" {
							rows = "[" + tagBindingItem(target, desired.TagValueID) + "]"
							scriptParentResponse(t, sdk, key, target.parent(), rows)
							planned = sdkBackupStorageTarget{}
							if err := p.prepareBackupTarget(ctx, common, request, class, 1, &planned); err == nil || len(planned.Body) != 0 {
								t.Fatal("cached absence hid binding")
							}
							if native && calls != 2 {
								t.Fatal("binding admission was not refreshed")
							}
						}
					}
					log := strings.Join(providerCommandLog(t, sdk), "\n")
					if native && (strings.Contains(log, "resource-manager tags bindings list") || strings.Contains(log, "storage buckets describe")) {
						t.Fatal("legacy fallback")
					}
					for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
						if strings.Contains(log, verb) {
							t.Fatal("preparation mutated resources")
						}
					}
				})
			}
		}
	}
}
