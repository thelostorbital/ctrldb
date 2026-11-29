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
)

func TestGoogleBackupDenyWriterPreservesBrackets(t *testing.T) {
	var original BackupDenyObservation
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "replacement", "late replacement", "late etag", "disabled", "forbidden", "absent", "user key", "late key", "key failure", "late key failure"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				c, sdk := testReadClient(t, "valid", 5*time.Second)
				if !native {
					legacyTransport(c)
				}
				if e := os.Mkdir(filepath.Join(sdk, "responses"), 0700); e != nil {
					t.Fatal(e)
				}
				c.clock = func() time.Time { return time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC) }
				request := backupDenyFixture(t, BackupHome)
				request.ProjectNumber = "123456789"
				backupTagResponses(t, sdk, request, "none")
				policy, e := RenderBackupDenyPolicy(request)
				if e != nil {
					t.Fatal(e)
				}
				policyRaw, _ := json.Marshal(backupPolicyResponse(t, policy))
				scriptResponse(t, sdk, "iam_policies_get_"+request.PolicyID, string(policyRaw), 0)
				scriptResponse(t, sdk, "iam_service-accounts_keys_list", "[]", 0)
				userKey := `[{"name":"projects/example-project/serviceAccounts/fixture/keys/key","keyType":"USER_MANAGED"}]`
				switch fault {
				case "user key":
					scriptResponse(t, sdk, "iam_service-accounts_keys_list", userKey, 0)
				case "late key":
					scriptResponseSequence(t, sdk, "iam_service-accounts_keys_list", "[]", userKey)
				case "key failure":
					scriptResponse(t, sdk, "iam_service-accounts_keys_list", "", 1)
				case "late key failure":
					scriptResponseSequence(t, sdk, "iam_service-accounts_keys_list", "[]", "[]")
					scriptResponse(t, sdk, "iam_service-accounts_keys_list.2", "", 1)
				}
				writer := request.Writer
				if fault == "replacement" {
					writer.UniqueID = "223456789012345678901"
				}
				if fault == "disabled" {
					writer.Disabled = true
				}
				first, _ := json.Marshal(writer)
				if fault == "late replacement" {
					writer.UniqueID = "223456789012345678901"
				}
				if fault == "late etag" {
					writer.Etag = "changed-etag"
				}
				second, _ := json.Marshal(writer)
				key := "iam_service-accounts_describe_" + request.Writer.Email
				if fault == "forbidden" || fault == "absent" {
					scriptResponse(t, sdk, key, "", 1)
				} else {
					scriptResponseSequence(t, sdk, key, string(first), string(second))
				}
				// Reproduce identity reuse across the original writer bracket.
				if strings.HasPrefix(fault, "late ") {
					c.reuseIdentities()
				}
				metadataCalls, policyCalls, keyCalls := 0, 0, 0
				if native {
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
					base := r.base
					readFixture := func(name string) string {
						raw, err := os.ReadFile(filepath.Join(sdk, "responses", name))
						if err != nil {
							t.Fatal(err)
						}
						return string(raw)
					}
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						raw, code := "", 200
						switch {
						case req.URL.Host == "iam.googleapis.com" && strings.HasSuffix(req.URL.Path, "/keys"):
							keyCalls++
							if req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+request.Writer.Email+"/keys" || req.URL.Query().Get("fields") != googleIAMKeysProjection || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || keyCalls > 2 || keyCalls != metadataCalls {
								t.Fatal("unsafe key dispatch or metadata order")
							}
							raw = `{}`
							if fault == "user key" || (fault == "late key" && keyCalls == 2) {
								raw = `{"keys":` + userKey + `}`
							}
							if fault == "key failure" || (fault == "late key failure" && keyCalls == 2) {
								code = 503
							}
						case req.URL.Host == "iam.googleapis.com" && strings.HasPrefix(req.URL.Path, "/v1/"):
							metadataCalls++
							if req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+request.Writer.Email || req.URL.Query().Get("fields") != googleIAMAccountProjection || metadataCalls > 2 {
								t.Fatal("unsafe metadata dispatch")
							}
							raw = string(first)
							if metadataCalls == 2 {
								raw = string(second)
							}
							if fault == "forbidden" {
								code = 403
							}
							if fault == "absent" {
								code = 404
							}
						case req.URL.Host == "iam.googleapis.com" && strings.HasPrefix(req.URL.Path, "/v2/"):
							policyCalls++
							raw = string(policyRaw)
						case req.URL.Path == "/v3/"+request.TagKeyID:
							raw = readFixture("resource-manager_tags_keys_describe_" + strings.ReplaceAll(request.TagKeyID, "/", "_"))
						case req.URL.Path == "/v3/"+request.TagValueID:
							raw = readFixture("resource-manager_tags_values_describe_" + strings.ReplaceAll(request.TagValueID, "/", "_"))
						case req.URL.Path == "/v3/tagBindings":
							raw = `{"tagBindings":` + readFixture("resource-manager_tags_bindings_list") + `}`
						default:
							return base.RoundTrip(req)
						}
						if req.Method != "GET" {
							t.Fatal("read-only observation mutated")
						}
						return inheritedRoleHTTPResponse(req, raw, code), nil
					})
					c.googleIdentity = r
				}
				got, err := c.ObserveBackupDeny(context.Background(), "operator@example.invalid", request, "synthetic-policy-uid")
				if (err == nil) != (fault == "none") || (err != nil && got != (BackupDenyObservation{})) {
					t.Fatal("writer admission changed", err)
				}
				if fault == "none" {
					if !native {
						original = got
					} else if original != got {
						t.Fatal("canonical deny observation changed")
					}
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				wantMetadata, wantKeys, wantPolicy := 1, 0, 0
				if fault == "none" {
					wantMetadata, wantKeys, wantPolicy = 2, 2, 1
				}
				if strings.HasPrefix(fault, "late ") {
					wantMetadata, wantKeys, wantPolicy = 2, 1, 1
				}
				if fault == "user key" || fault == "key failure" {
					wantKeys = 1
				}
				if fault == "late key" || fault == "late key failure" {
					wantKeys = 2
				}
				if native {
					if metadataCalls != wantMetadata || policyCalls != wantPolicy || keyCalls != wantKeys || strings.Contains(log, "iam service-accounts describe") || strings.Contains(log, "iam service-accounts keys list") {
						t.Fatal("metadata bracket or fallback changed")
					}
				} else if strings.Count(log, "iam service-accounts describe") != wantMetadata {
					t.Fatal("writer metadata was reused")
				}
				if !native && strings.Count(log, "iam service-accounts keys list") != wantKeys {
					t.Fatal("metadata-before-keys order changed")
				}
				for _, mutation := range []string{" create ", " delete ", " update ", " set-iam-policy "} {
					if strings.Contains(log, mutation) {
						t.Fatal("read-only writer observation mutated")
					}
				}
			})
		}
	}
}
