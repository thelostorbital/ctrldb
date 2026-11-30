// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestDeploymentPolicyReadsBothOriginalGenerations(t *testing.T) {
	testDeploymentPolicyReads(t, false)
}
func TestGoogleDeploymentPolicyReadsBothOriginalGenerations(t *testing.T) {
	testDeploymentPolicyReads(t, true)
}
func testDeploymentPolicyReads(t *testing.T, native bool) {
	t.Helper()
	for _, fault := range []string{"none", "missing-policy", "missing-ceiling", "policy-changed", "ceiling-changed", "hash", "ceiling", "missing-approver", "corrupt", "denied", "bucket-replaced", "expired-access", "canceled", "expired-during-read", "rollback-during-read", "canceled-during-read", "foreign-project", "seed-empty", "seed-policy-only", "seed-ceiling-only", "seed-complete", "seed-appeared", "seed-disappeared", "seed-wrong-content", "metadata-drift", "labels-drift", "labels-alias", "bucket-forbidden", "bucket-absent", "bucket-quota", "bucket-unavailable", "identity-drift", "metadata-quota", "metadata-unavailable", "late-metadata-denied"} {
		t.Run(fault, func(t *testing.T) {
			initial := strings.HasPrefix(fault, "seed-")
			mode := "released"
			if fault == "bucket-replaced" || fault == "expired-access" || fault == "foreign-project" || fault == "identity-drift" {
				mode = fault
			}
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			now := fixedClock()
			plan, err := provision.Parse(a.PlanJSON())
			if err != nil {
				t.Fatal(err)
			}
			review, err := plan.Review(now)
			if err != nil {
				t.Fatal(err)
			}
			policy := control.ApprovedPolicyV1{Schema: control.ApprovedPolicySchemaV1, SHA256: review.PolicySHA256, ApprovedBy: a.Scope().Account, PlanID: "plan-1111111111111111"}
			ceiling := control.CostCeilingV1{Schema: control.CostCeilingSchemaV1, Environment: a.Scope().Environment, CeilingMicros: review.MonthlyCostCeilingMicros, EstimatedRunMicros: 1, Currency: "USD", ApprovedBy: a.Scope().Account, PlanID: "plan-2222222222222222"}
			if fault == "hash" {
				policy.SHA256 = strings.Repeat("f", 64)
			}
			if fault == "ceiling" {
				ceiling.CeilingMicros++
			}
			names := []string{"policy/" + a.Scope().Environment + "/manifest-approved.json", "policy/" + a.Scope().Environment + "/cost-ceiling.json"}
			bodies := [][]byte{}
			served := [][]byte{}
			metadata := []string{}
			for i, value := range []any{policy, ceiling} {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if fault == "missing-approver" && i == 0 {
					var fields map[string]any
					if json.Unmarshal(raw, &fields) != nil {
						t.Fatal("fixture")
					}
					delete(fields, "approvedBy")
					raw, err = json.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
				}
				if initial && fault != "seed-wrong-content" {
					seeds, err := control.DeploymentPolicySeedObjects(a, 123, now)
					if err != nil {
						t.Fatal(err)
					}
					raw = seeds[i].Content
				}
				bodies = append(bodies, raw)
				var crc [4]byte
				binary.BigEndian.PutUint32(crc[:], control.DescribeContent(raw).CRC32C)
				wire := map[string]any{"bucket": access.original.Identity.Name, "name": names[i], "generation": strconv.Itoa(125 + i), "metageneration": "1", "size": strconv.Itoa(len(raw)), "crc32c_hash": base64.StdEncoding.EncodeToString(crc[:]), "timeCreated": now.Add(-time.Second).Format(time.RFC3339Nano)}
				metadata = append(metadata, sdkRecordMetadataFixtureJSON(t, wire))
				if fault == "corrupt" && i == 0 {
					raw = append(raw, ' ')
				}
				served = append(served, raw)
				pinned := objectURL(access.original.Identity.Name, names[i]) + "#" + strconv.Itoa(125+i)
				scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(raw), 0)
			}
			responses := []string{metadata[0], metadata[1], metadata[0], metadata[1]}
			if initial {
				switch fault {
				case "seed-empty":
					responses = []string{"[]\n", "[]\n", "[]\n", "[]\n"}
				case "seed-policy-only":
					responses[1], responses[3] = "[]\n", "[]\n"
				case "seed-ceiling-only":
					responses[0], responses[2] = "[]\n", "[]\n"
				case "seed-appeared":
					responses[0] = "[]\n"
				case "seed-disappeared":
					responses[2] = "[]\n"
				}
			}
			if fault == "missing-policy" {
				responses[0] = "[]\n"
			}
			if fault == "missing-ceiling" {
				responses[1] = "[]\n"
			}
			if fault == "policy-changed" {
				responses[2] = strings.ReplaceAll(responses[2], `"generation": "125"`, `"generation": "127"`)
			}
			if fault == "ceiling-changed" {
				responses[3] = strings.ReplaceAll(responses[3], `"generation": "126"`, `"generation": "127"`)
			}
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			counter := runtime.python + ".policy-count"
			metadataCalls := 0
			mediaReads := 0
			script := "#!/bin/sh\n" + lockFixtureIdentityScript(mode) + "n=0; if [ -f " + quote(counter) + " ]; then n=$(cat " + quote(counter) + "); fi\ncase \"$n\" in\n"
			// Each metadata call must request the exact policy object, not a prefix list.
			for i, response := range responses {
				target := sdkRecordReadTarget{Account: a.Scope().Account, Project: a.Scope().Project, Bucket: access.original.Identity.Name, Object: names[i%2], Mode: "get"}
				targetRaw, err := json.Marshal(target)
				if err != nil {
					t.Fatal(err)
				}
				script += strconv.Itoa(i) + ") [ \"$6\" = " + quote(string(targetRaw)) + " ] || exit 87\nprintf '%s' " + quote(strconv.Itoa(i+1)) + " > " + quote(counter) + "\nprintf '%s' " + quote(response) + ";;\n"
			}
			script += "*) exit 89;;\nesac\n"
			if fault == "denied" {
				script = "#!/bin/sh\nexit 23\n"
			}
			if fault == "metadata-quota" || fault == "metadata-unavailable" {
				script += "exit 23\n"
			}
			if fault == "late-metadata-denied" {
				script += "if [ \"$n\" = 2 ]; then exit 23; fi\n"
			}
			if err := os.WriteFile(fixtureInterpreter(t, sdk), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}

			bucketKey := "storage_buckets_describe_gs:__" + access.original.Identity.Name
			bucketRaw, err := os.ReadFile(filepath.Join(sdk, "responses", bucketKey))
			if err != nil {
				t.Fatal(err)
			}
			bucketAfter := string(bucketRaw)
			switch fault {
			case "bucket-replaced":
				bucketAfter = strings.ReplaceAll(bucketAfter, "1234567890123456", "1234567890123457")
			case "metadata-drift", "labels-drift":
				var wire map[string]any
				if json.Unmarshal(bucketRaw, &wire) != nil {
					t.Fatal("bucket fixture")
				}
				if fault == "metadata-drift" {
					wire["metageneration"] = "7"
				} else {
					wire["labels"] = map[string]string{"ctrldb-review": "foreign"}
				}
				bucketAfter = string(backupBucketJSON(t, wire))
			case "labels-alias":
				bucketAfter = strings.Replace(bucketAfter, `"labels":`, `"Labels":`, 1)
			}
			scriptResponseSequence(t, sdk, bucketKey, string(bucketRaw), bucketAfter)
			providerFailure := fault == "bucket-forbidden" || fault == "bucket-absent" || fault == "bucket-quota" || fault == "bucket-unavailable"
			if providerFailure {
				scriptResponse(t, sdk, bucketKey+".1", "", 1)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if strings.HasSuffix(fault, "-during-read") {
				c.clock = func() time.Time {
					count, _ := os.ReadFile(counter)
					if native {
						count = []byte(strconv.Itoa(metadataCalls))
					}
					if string(count) == "2" {
						switch fault {
						case "expired-during-read":
							return access.validUntil
						case "rollback-during-read":
							return now.Add(-time.Second)
						case "canceled-during-read":
							cancel()
						}
					}
					return now
				}
			}

			observe := func() (deploymentPolicyObservation, error) {
				if initial {
					return c.observeDeploymentPolicySeedState(ctx, runtime, a, access, 123)
				}
				return c.observeDeploymentPolicy(ctx, runtime, a, access)
			}
			validSeed := fault == "seed-empty" || fault == "seed-policy-only" || fault == "seed-ceiling-only" || fault == "seed-complete"
			var baseline deploymentPolicyObservation
			buckets := 0
			if native {
				if fault == "none" || validSeed {
					baseline, err = observe()
					if err != nil {
						t.Fatal("legacy baseline", err)
					}
					if err = os.Remove(counter); err != nil {
						t.Fatal(err)
					}
				}
				sdkInfo, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": runtime.python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": runtime.root}})
				scriptResponse(t, sdk, "info", string(sdkInfo), 0)
				runtime, err = discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
				if err != nil {
					t.Fatal("native fixture runtime", err)
				}
				user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
				reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
				base := reader.base
				bracketStart := len(commandLog(t, sdk))
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "storage.googleapis.com" && req.URL.Query().Get("alt") == "media" {
						i := mediaReads
						mediaReads++
						for i < len(names) && responses[i] == "[]\n" {
							i++
						}
						if i >= len(names) || metadataCalls != 2 || buckets != 1 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name+"/o/"+names[i] || req.URL.Query().Get("generation") != strconv.Itoa(125+i) || len(req.URL.Query()) != 3 || req.Header.Get("Accept-Encoding") != "identity" {
							t.Fatal("unbound policy media read", i, metadataCalls)
						}
						return inheritedRoleHTTPResponse(req, string(served[i]), 200), nil
					}
					if req.URL.Host == "storage.googleapis.com" && strings.Contains(req.URL.Path, "/o/") {
						i := metadataCalls
						metadataCalls++
						if i >= len(responses) || buckets != 1 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name+"/o/"+names[i%2] || req.URL.Query().Get("fields") != recordMetadataFields || len(req.URL.Query()) != 3 {
							t.Fatal("unbound policy object read")
						}
						cats := mediaReads + strings.Count(strings.Join(commandLog(t, sdk)[bracketStart:], "\n"), "storage cat ")
						expectedCats := 0
						if i >= 2 {
							for _, response := range responses[:2] {
								if response != "[]\n" {
									expectedCats++
								}
							}
						}
						if cats != expectedCats {
							t.Fatal("lost paired metadata/media bracket", i, cats)
						}
						raw, status := recordMetadataProviderFixture(t, []byte(responses[i]))
						switch fault {
						case "denied":
							status = 403
						case "metadata-quota":
							status = 429
						case "metadata-unavailable":
							status = 503
						case "late-metadata-denied":
							if i == 2 {
								status = 403
							}
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					}
					if req.URL.Host == "storage.googleapis.com" {
						buckets++
						if buckets > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+access.original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
							t.Fatal("unbound bucket request")
						}
						cats := mediaReads + strings.Count(strings.Join(commandLog(t, sdk)[bracketStart:], "\n"), "storage cat ")
						expectedCats := 0
						for _, r := range responses[:2] {
							if r != "[]\n" {
								expectedCats++
							}
						}
						if buckets == 1 && (metadataCalls != 0 || cats != 0) || buckets == 2 && (metadataCalls != 4 || cats != expectedCats) {
							t.Fatal("lost object metadata/media bracket", buckets, metadataCalls, cats)
						}
						body, status := string(bucketRaw), 200
						if buckets == 2 {
							body = bucketAfter
						}
						switch fault {
						case "bucket-forbidden":
							status = 403
						case "bucket-absent":
							status = 404
						case "bucket-quota":
							status = 429
						case "bucket-unavailable":
							status = 503
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					}
					if fault == "identity-drift" && buckets == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
					return base.RoundTrip(req)
				})
				c.googleIdentity = reader
			}
			dispatchStart := len(commandLog(t, sdk))
			got, err := observe()
			calls := commandLog(t, sdk)[dispatchStart:]
			for _, call := range calls {
				for _, verb := range []string{" create ", " update ", " delete ", " cp ", " set-iam-policy "} {
					if strings.Contains(call, verb) {
						t.Fatal("read mutated provider")
					}
				}
				if native && (strings.Contains(call, "storage buckets describe ") || strings.Contains(call, "storage cat ") || strings.Contains(call, "sdk-lock-identity")) {
					t.Fatal("legacy bucket or identity fallback")
				}
			}
			if (fault == "expired-access" || fault == "canceled") && (len(calls) != 0 || buckets != 0) {
				t.Fatal("invalid input dispatched")
			}
			if native {
				if _, err := os.Stat(counter); !os.IsNotExist(err) {
					t.Fatal("legacy object metadata dispatched", err)
				}
				if (fault == "denied" || fault == "metadata-quota" || fault == "metadata-unavailable") && metadataCalls != 1 {
					t.Fatal("failed metadata read replayed", metadataCalls)
				}
				if fault == "late-metadata-denied" && metadataCalls != 3 {
					t.Fatal("late metadata failure replayed", metadataCalls)
				}
			}
			if native && providerFailure && buckets != 1 {
				t.Fatal("failed bucket read replayed")
			}
			if native && (fault == "none" || validSeed) && (buckets != 2 || metadataCalls != 4 || !bytes.Equal(got.document, baseline.document) || got.validUntil != baseline.validUntil) {
				t.Fatal("canonical policy observation changed", err)
			}
			if fault != "none" && !validSeed {
				if err == nil || len(got.document) > 0 {
					t.Fatal("invalid policy observation accepted", fault)
				}
				return
			}
			if initial {
				if err != nil || !got.freshForSeedState(a, access.original, now) || got.freshForSeedState(a, access.original, access.validUntil) || len(got.records) != 2 {
					t.Fatal("initial state unavailable", err)
				}
				complete := fault == "seed-complete"
				if got.freshFor(a, access.original, now) != complete {
					t.Fatal("partial state treated as complete")
				}
				for i, record := range got.records {
					exists := responses[i] != "[]\n"
					if record.Exists != exists || record.Name != names[i] || string(record.Before) != responses[i] || string(record.After) != responses[i+2] {
						t.Fatal("presence evidence lost")
					}
					if exists {
						if string(record.Content) != string(bodies[i]) || uint64(record.Descriptor.Generation) != uint64(125+i) {
							t.Fatal("original seed lost")
						}
					} else if len(record.Content) != 0 || record.Descriptor.Generation != 0 {
						t.Fatal("absent object acquired content")
					}
				}
				return
			}
			if err != nil || !got.freshFor(a, access.original, now) || got.freshFor(a, access.original, access.validUntil) {
				t.Fatal("valid observation unavailable", err)
			}
			var wire struct{ Records []deploymentPolicyRecord }
			if json.Unmarshal(got.document, &wire) != nil || len(wire.Records) != 2 {
				t.Fatal("missing evidence")
			}
			for i, r := range wire.Records {
				if r.Name != names[i] || uint64(r.Descriptor.Generation) != uint64(125+i) || string(r.Content) != string(bodies[i]) || len(r.Before) == 0 || len(r.After) == 0 {
					t.Fatal("original record evidence lost")
				}
			}
		})
	}
}
