// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGooglePolicyAccessBucketBracket(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "denied-0", "denied-1", "denied-2", "denied-3", "denied-4", "unknown-boundary", "wrong-object", "bucket-replaced", "labels-drift", "labels-alias", "metadata-drift", "identity-drift", "expired-before", "expires-during", "clock-regression", "canceled", "missing-approval", "wrong-original", "forbidden", "absent", "quota", "unavailable"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, original, wire := deploymentControlAccessFixture(t)
			installPolicyAccessSDK(t, c, sdk, a, original, "none")
			started, now := fixedClock(), fixedClock()
			c.clock = func() time.Time { return now }
			c.evidenceTTL = 30 * time.Second
			raw := string(backupBucketJSON(t, wire))
			scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+original.Identity.Name, raw, 0)
			_, probes, err := deploymentPolicyAccessTarget(a, original, started)
			if err != nil {
				t.Fatal(err)
			}
			var expected deploymentPolicyAccess
			if fault == "none" {
				expected, err = c.observeDeploymentPolicyAccess(context.Background(), a, original)
				if err != nil {
					t.Fatal("legacy evidence", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
			reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := reader.base
			buckets, permissions := 0, 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(body string, status int) (*http.Response, error) {
					return inheritedRoleHTTPResponse(req, body, status), nil
				}
				switch req.URL.Host {
				case "storage.googleapis.com":
					buckets++
					if buckets > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
						t.Fatal("unbound bucket request")
					}
					if buckets == 1 && permissions != 0 || buckets == 2 && permissions != len(probes) {
						t.Fatal("lost permission bracket")
					}
					body, status := raw, 200
					if buckets == 2 {
						switch fault {
						case "bucket-replaced":
							body = strings.ReplaceAll(body, "1234567890123456", "1234567890123457")
						case "labels-drift":
							wire["labels"] = map[string]string{"ctrldb-review": "foreign"}
							body = string(backupBucketJSON(t, wire))
						case "metadata-drift":
							wire["metageneration"] = "4"
							body = string(backupBucketJSON(t, wire))
						}
					}
					switch fault {
					case "labels-alias":
						body = strings.Replace(body, `"labels":`, `"Labels":`, 1)
					case "forbidden":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "expires-during":
						now = started.Add(c.evidenceTTL)
					case "clock-regression":
						now = started.Add(-time.Second)
					}
					return response(body, status)
				case "policytroubleshooter.googleapis.com":
					if permissions >= len(probes) || buckets != 1 || req.Method != "POST" || req.URL.Path != "/v3beta/iam:troubleshoot" {
						t.Fatal("unbound permission request")
					}
					probe := probes[permissions].Probe
					target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: "123456789", Probe: probe}
					var input struct {
						Tuple googleContextIAMTuple `json:"accessTuple"`
					}
					if json.NewDecoder(req.Body).Decode(&input) != nil {
						t.Fatal("invalid tuple")
					}
					if input.Tuple.Principal != probe.Principal || input.Tuple.Resource != probe.FullResourceName || input.Tuple.Permission != probe.Permission || input.Tuple.Context.Resource.Name != probe.ResourceName || input.Tuple.Context.Resource.Type != probe.ResourceType || input.Tuple.Context.Resource.Service != probe.ResourceService {
						t.Fatal("permission target changed")
					}
					overall, allow, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "PAB_ACCESS_STATE_ALLOWED"
					if fault == "denied-"+strconv.Itoa(permissions) {
						overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
					}
					if fault == "unknown-boundary" && permissions == len(probes)-1 {
						overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
					}
					body := googleContextProvider(t, target, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", pab)
					if fault == "wrong-object" && permissions == len(probes)-1 {
						body = strings.ReplaceAll(body, "cost-ceiling.json", "foreign.json")
					}
					permissions++
					return response(body, 200)
				}
				if fault == "identity-drift" && buckets == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
					return response(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200)
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "expired-before":
				now = a.ValidUntil()
			case "missing-approval":
				a = control.DeploymentApproval{}
			case "wrong-original":
				original.Identity.Project = "foreign-project"
			}
			before := len(commandLog(t, sdk))
			got, err := c.observeDeploymentPolicyAccess(ctx, a, original)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.JSON(), expected.JSON()) || !got.freshFor(a, original, started) || buckets != 2 || permissions != len(probes) {
					t.Fatal("canonical policy evidence changed", err, buckets, permissions)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe policy access", fault)
			}
			if fault == "canceled" || fault == "expired-before" || fault == "missing-approval" || fault == "wrong-original" {
				if buckets != 0 || permissions != 0 || len(commandLog(t, sdk)) != before {
					t.Fatal("invalid input dispatched")
				}
			}
			if fault == "forbidden" || fault == "absent" || fault == "quota" || fault == "unavailable" {
				if buckets != 1 || permissions != 0 {
					t.Fatal("failed bucket read replayed")
				}
			}
			for _, cmd := range commandLog(t, sdk)[before:] {
				if cmd != "info --format=json(basic.python_location,basic.version,installation.sdk_root) --quiet --verbosity=error" {
					t.Fatal("legacy cloud API or mutation dispatched")
				}
			}
		})
	}
}
