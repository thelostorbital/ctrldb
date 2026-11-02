// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleAuditOwnerAccessBucketBracket(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "bucket replacement", "labels drift", "labels alias", "forbidden", "absent", "quota", "unavailable", "guard replacement", "identity drift", "object mismatch", "missing deny", "unknown boundary", "expired", "canceled", "wrong guard"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, s, _ := auditCreationRecordFixture(t)
			guard := deletionGuardFixture(t)
			started := c.clock()
			now := started
			c.clock = func() time.Time { return now }
			c.evidenceTTL = 30 * time.Second
			object := "operations/" + a.Scope().Environment + "/" + a.Scope().OperationID + "/deployment/owner.json"
			content := []byte(`{"syntheticOwner":true}`)
			_, probes, err := auditOwnerAccessTarget(a, s, object, started)
			if err != nil {
				t.Fatal(err)
			}
			probes = append(probes, deploymentControlDeletionProbes(guard, s.original)...)
			var rows []backupAccessSDKFixture
			for i, p := range probes {
				target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: guard.ProjectNumber, Probe: p.Probe}
				overall, deny := "CAN_ACCESS", "DENY_ACCESS_STATE_NOT_DENIED"
				if i >= 3 {
					overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
				}
				rows = append(rows, backupAccessSDKFixture{target, iamContextFixture(t, target, overall, "ALLOW_ACCESS_STATE_GRANTED", deny, "PAB_ACCESS_STATE_ALLOWED")})
			}
			installBackupAccessSDK(t, c, sdk, rows, guard)
			scriptResponse(t, sdk, "iam_policies_get_"+guard.PolicyID, string(guard.Original), 0)
			var expected deploymentAuditOwnerAccess
			if fault == "none" {
				expected, err = c.observeDeploymentAuditOwnerAccess(context.Background(), a, s, object, content, guard, started)
				if err != nil {
					t.Fatal("legacy evidence", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
			reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := reader.base
			buckets, guards, permissions := 0, 0, 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(raw string, status int) (*http.Response, error) {
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				switch req.URL.Host {
				case "storage.googleapis.com":
					buckets++
					if buckets > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+s.original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
						t.Fatal("unbound bucket request")
					}
					if buckets == 1 && (guards != 1 || permissions != 0) || buckets == 2 && (guards != 1 || permissions != len(probes)) {
						t.Fatal("lost permission bracket", buckets, guards, permissions)
					}
					raw := string(s.response)
					status := 200
					switch fault {
					case "bucket replacement":
						if buckets == 2 {
							raw = strings.ReplaceAll(raw, "1234567890123456", "1234567890123457")
						}
					case "labels drift":
						if buckets == 2 {
							var w map[string]any
							_ = json.Unmarshal(s.response, &w)
							w["labels"] = map[string]string{"managed-by": "foreign"}
							raw = string(backupBucketJSON(t, w))
						}
					case "labels alias":
						raw = strings.Replace(raw, `"labels":`, `"Labels":`, 1)
					case "forbidden":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "expired":
						now = started.Add(c.evidenceTTL)
					}
					return response(raw, status)
				case "iam.googleapis.com":
					guards++
					if guards > 2 || req.Method != "GET" || req.URL.Path != "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F"+guard.ProjectNumber+"/denypolicies/"+guard.PolicyID {
						t.Fatal("unbound guard read", req.URL.Path)
					}
					raw := string(guard.Original)
					if fault == "guard replacement" && guards == 2 {
						raw = strings.Replace(raw, "original-policy-uid", "replacement-policy-uid", 1)
					}
					return response(raw, 200)
				case "policytroubleshooter.googleapis.com":
					if permissions >= len(probes) || buckets != 1 || guards != 1 || req.Method != "POST" || req.URL.Path != "/v3beta/iam:troubleshoot" {
						t.Fatal("unbound permission dispatch")
					}
					target := rows[permissions].Target
					var input struct {
						Tuple googleContextIAMTuple `json:"accessTuple"`
					}
					if json.NewDecoder(req.Body).Decode(&input) != nil {
						t.Fatal("invalid tuple")
					}
					q := target.Probe
					if input.Tuple.Principal != q.Principal || input.Tuple.Resource != q.FullResourceName || input.Tuple.Permission != q.Permission || input.Tuple.Context.Resource.Name != q.ResourceName || input.Tuple.Context.Resource.Type != q.ResourceType || input.Tuple.Context.Resource.Service != q.ResourceService {
						t.Fatal("permission target changed")
					}
					overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
					if permissions >= 3 {
						overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
					}
					if fault == "missing deny" && permissions == 4 {
						allow, deny = "ALLOW_ACCESS_STATE_NOT_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED"
					}
					if fault == "unknown boundary" && permissions == 2 {
						overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
					}
					raw := googleContextProvider(t, target, overall, allow, deny, pab)
					if fault == "object mismatch" && permissions == 2 {
						raw = strings.ReplaceAll(raw, object, "operations/foreign/owner.json")
					}
					permissions++
					return response(raw, 200)
				}
				if fault == "identity drift" && buckets == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
					return response(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200)
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "wrong guard" {
				guard.Project = "foreign-project"
			}
			before := len(commandLog(t, sdk))
			got, err := c.observeDeploymentAuditOwnerAccess(ctx, a, s, object, content, guard, started)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.JSON(), expected.JSON()) || !got.freshFor(a, s.original, object, content, guard, started) || buckets != 2 || guards != 2 || permissions != len(probes) {
					t.Fatal("canonical access evidence changed", err, buckets, guards, permissions)
				}
			} else if err == nil || len(got.JSON()) != 0 || got.guardSHA256 != "" {
				t.Fatal("partial or unsafe access evidence", fault)
			}
			if (fault == "canceled" || fault == "wrong guard") && (buckets != 0 || guards != 0 || permissions != 0 || len(commandLog(t, sdk)) != before) {
				t.Fatal("invalid input dispatched")
			}
			for _, cmd := range commandLog(t, sdk)[before:] {
				if cmd != "info --format=json(basic.python_location,basic.version,installation.sdk_root) --quiet --verbosity=error" {
					t.Fatal("legacy cloud API or mutation dispatched")
				}
			}
		})
	}
}
