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
)

func TestAuditOwnerReadbackRequiresExactOriginalObjectAndGuard(t *testing.T) {
	testAuditOwnerReadback(t, false)
}
func TestGoogleAuditOwnerReadbackRequiresExactOriginalObjectAndGuard(t *testing.T) {
	testAuditOwnerReadback(t, true)
}
func testAuditOwnerReadback(t *testing.T, native bool) {
	t.Helper()
	for _, fault := range []string{"none", "refreshed-access", "changed-refresh-guard", "expired-refresh", "original-expired-during-insert", "replacement", "disappeared", "metadata-change", "corrupt-media", "bucket-replacement", "guard-drift", "guard-missing", "identity-drift", "denied", "response-substitution", "content-substitution", "expired", "clock-regression", "access-after-dispatch", "missing-access", "missing-custody", "canceled", "bucket-forbidden", "bucket-absent", "bucket-quota", "bucket-unavailable", "labels-alias", "metadata-quota", "metadata-unavailable", "metadata-canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, bucket, _ := auditCreationRecordFixture(t)
			guard := deletionGuardFixture(t)
			policy, err := parseDeploymentDeletionGuard(guard.Original, guard, c.clock())
			if err != nil {
				t.Fatal(err)
			}
			guard.Original = policy
			started := fixedClock().Add(7 * time.Second)
			dispatched, received := fixedClock().Add(5*time.Second), fixedClock().Add(6*time.Second)
			c.clock = func() time.Time { return started }
			c.evidenceTTL = time.Minute
			object := "operations/" + a.Scope().Environment + "/" + a.Scope().OperationID + "/deployment/owner.json"
			content := []byte(`{"syntheticOwner":true}`)
			// Synthetic admission exercises the consumer. The access-reader tests cover
			// the actual read-only credential/permission gate; neither test grants custody.
			access := deploymentAuditOwnerAccess{scope: a.Scope(), original: bucket.original, projectNumber: bucket.projectNumber, object: object, contentSHA256: backupHash(content), guardSHA256: backupHash(policy), observedAt: fixedClock().Add(4 * time.Second), validUntil: fixedClock().Add(time.Minute), document: []byte(`{"syntheticAdmission":true}`), guard: guard}
			var checksum [4]byte
			binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(content).CRC32C)
			wire := map[string]any{"bucket": bucket.original.Identity.Name, "name": object, "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(content)), "crc32c": base64.StdEncoding.EncodeToString(checksum[:]), "timeCreated": dispatched.Add(500 * time.Millisecond).Format(time.RFC3339Nano), "contentType": "application/json"}
			response, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			wire["timeCreated"] = dispatched.Add(500 * time.Millisecond).UTC().Format("2006-01-02T15:04:05.000000+00:00")
			wire["crc32c_hash"] = wire["crc32c"]
			delete(wire, "crc32c")
			delete(wire, "contentType")
			encode := func() string {
				// Independent fixture for the SDK's ordered metadata projection.
				parts := make([]string, 0, 7)
				for _, key := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c_hash", "timeCreated"} {
					value, err := json.Marshal(wire[key])
					if err != nil {
						t.Fatal(err)
					}
					parts = append(parts, strconv.Quote(key)+": "+string(value))
				}
				return "[{" + strings.Join(parts, ", ") + "}]\n"
			}
			before, after := encode(), encode()
			switch fault {
			case "replacement":
				wire["generation"] = "125"
				after = encode()
			case "disappeared":
				after = "[]"
			case "metadata-change":
				wire["metageneration"] = "2"
				after = encode()
			}
			python := filepath.Join(t.TempDir(), "python")
			marker := python + ".once"
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			script := "#!/bin/sh\n" + lockFixtureIdentityScript(fault, guard)
			script += "printf 'sdk-owner-metadata\n' >> \"$CLOUDSDK_CONFIG/commands.log\"\n"
			script += "if [ -e " + quote(marker) + " ]; then printf '%s' " + quote(after) + "; else printf x > " + quote(marker) + "; printf '%s' " + quote(before) + "; fi\n"
			if fault == "denied" || strings.HasPrefix(fault, "metadata-") && fault != "metadata-change" {
				script += "printf SYNTHETIC_SECRET >&2; exit 23\n"
			}
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(python)
			if err != nil {
				t.Fatal(err)
			}
			runtime := sdkRuntime{version: "560.0.0", root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
			bucketAfter := string(bucket.response)
			if fault == "bucket-replacement" {
				bucketAfter = strings.ReplaceAll(bucketAfter, "1234567890123456", "1234567890123457")
			}
			if fault == "labels-alias" {
				bucketAfter = strings.Replace(bucketAfter, `"labels":`, `"Labels":`, 1)
			}
			scriptResponseSequence(t, sdk, "storage_buckets_describe_gs:__"+bucket.original.Identity.Name, string(bucket.response), bucketAfter)
			if strings.HasPrefix(fault, "bucket-") && fault != "bucket-replacement" {
				scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+bucket.original.Identity.Name+".1", "", 1)
			}
			pinned := objectURL(bucket.original.Identity.Name, object) + "#124"
			media := string(content)
			if fault == "corrupt-media" {
				media += " "
			}
			scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), media, 0)
			switch fault {
			case "response-substitution":
				response = []byte(strings.ReplaceAll(string(response), `"generation":"124"`, `"generation":"125"`))
			case "content-substitution":
				content = []byte(`{"otherOwner":true}`)
			case "expired":
				c.clock = func() time.Time { return access.validUntil }
			case "clock-regression":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls > 5 {
						return started.Add(-time.Second)
					}
					return started
				}
			case "access-after-dispatch":
				access.observedAt = received
			case "missing-access":
				access = deploymentAuditOwnerAccess{}
			}
			originalAccess := access
			if fault == "refreshed-access" || fault == "changed-refresh-guard" || fault == "expired-refresh" || fault == "original-expired-during-insert" {
				started = fixedClock().Add(2 * time.Minute)
				c.clock = func() time.Time { return started }
				access.observedAt, access.validUntil = started, started.Add(time.Minute)
				if fault == "changed-refresh-guard" {
					originalAccess.guardSHA256 = "different"
				}
				if fault == "expired-refresh" {
					access.validUntil = started
				}
				if fault == "original-expired-during-insert" {
					originalAccess.validUntil = received
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			var baselineDescriptor control.ObjectDescriptor
			var baselineProof []byte
			var baselineUntil time.Time
			bucketCalls, guardCalls, metadataCalls := 0, 0, 0
			if native {
				if fault == "none" {
					baselineDescriptor, baselineProof, baselineUntil, err = c.readSubmittedAuditOwner(ctx, runtime, a, bucket, originalAccess, access, object, content, response, dispatched, received)
					if err != nil {
						t.Fatal("legacy baseline", err)
					}
					if err := os.Remove(marker); err != nil {
						t.Fatal(err)
					}
				}
				// Native identity revalidates the discovered interpreter. Route that
				// interpreter to this same synthetic metadata program.
				sdkInfo, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": runtime.root}})
				scriptResponse(t, sdk, "info", string(sdkInfo), 0)
				runtime, err = discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
				if err != nil {
					t.Fatal("native fixture runtime", err)
				}
				user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
				reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
				base := reader.base
				bracketStart := len(commandLog(t, sdk))
				// The pinned media read uses the official client; the emulation
				// answers it from the scripted fixture and logs it as storage cat.
				media := &gcloudEmulation{t: t, config: sdk}
				media.register()
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "storage.googleapis.com" && req.URL.Query().Get("alt") == "media" {
						return media.RoundTrip(req)
					}
					if req.URL.Host == "storage.googleapis.com" && strings.Contains(req.URL.Path, "/o/") {
						metadataCalls++
						if metadataCalls > 2 || bucketCalls != 1 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+bucket.original.Identity.Name+"/o/"+object || req.URL.Query().Get("fields") != recordMetadataFields || len(req.URL.Query()) != 3 {
							t.Fatal("unbound current object read")
						}
						calls := strings.Join(commandLog(t, sdk)[bracketStart:], "\n")
						if strings.Count(calls, "storage cat ") != metadataCalls-1 {
							t.Fatal("lost current-object/media bracket")
						}
						selected := before
						if metadataCalls == 2 {
							selected = after
						}
						raw, status := recordMetadataProviderFixture(t, []byte(selected))
						switch fault {
						case "denied":
							status = 403
						case "metadata-quota":
							status = 429
						case "metadata-unavailable":
							status = 503
						case "metadata-canceled":
							cancel()
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					}
					if req.URL.Host == "storage.googleapis.com" {
						bucketCalls++
						if bucketCalls > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+bucket.original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
							t.Fatal("unbound bucket read")
						}
						calls := strings.Join(commandLog(t, sdk)[bracketStart:], "\n")
						objects := metadataCalls
						cats := strings.Count(calls, "storage cat ")
						if bucketCalls == 1 && (objects != 0 || cats != 0) || bucketCalls == 2 && (objects != 2 || cats != 1) {
							t.Fatal("lost metadata/media bracket", bucketCalls, objects, cats)
						}
						raw := string(bucket.response)
						if bucketCalls == 2 {
							raw = bucketAfter
						}
						status := 200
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
						return inheritedRoleHTTPResponse(req, raw, status), nil
					}
					if req.URL.Host == "iam.googleapis.com" {
						guardCalls++
						if guardCalls > 2 || req.Method != "GET" || req.URL.Path != "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F"+guard.ProjectNumber+"/denypolicies/"+guard.PolicyID {
							t.Fatal("unbound guard read")
						}
						raw := string(guard.Original)
						status := 200
						if fault == "guard-drift" && guardCalls == 2 {
							raw = strings.Replace(raw, "original-policy-uid", "replacement-policy-uid", 1)
						}
						if fault == "guard-missing" {
							status = 404
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					}
					if fault == "identity-drift" && bucketCalls == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
					return base.RoundTrip(req)
				})
				c.googleIdentity = reader
			}
			count := len(commandLog(t, sdk))
			var descriptor control.ObjectDescriptor
			var proof []byte
			var until time.Time
			if fault == "missing-custody" {
				target := sdkDeploymentAuditOwnerInsertTarget{Approval: a, Bucket: bucket.original.Identity.Name, Object: object, Content: content}
				descriptor, proof, until, err = c.verifyCreatedAuditOwnerReadback(ctx, runtime, target, access, response, dispatched, received)
			} else {
				descriptor, proof, until, err = c.readSubmittedAuditOwner(ctx, runtime, a, bucket, originalAccess, access, object, content, response, dispatched, received)
			}
			if fault == "none" || fault == "refreshed-access" {
				if err != nil || descriptor.Generation != 124 || !descriptor.MatchesContent(content) || !until.Equal(access.validUntil) {
					t.Fatal("readback failed", err)
				}
				if native && fault == "none" && (descriptor != baselineDescriptor || !bytes.Equal(proof, baselineProof) || until != baselineUntil) {
					t.Fatal("canonical readback proof changed")
				}
				var saved struct {
					ResponseSHA256, ContentSHA256, GuardSHA256 string
					Before, After, BucketBefore, BucketAfter   json.RawMessage
				}
				if json.Unmarshal(proof, &saved) != nil || saved.ResponseSHA256 != backupHash(response) || saved.ContentSHA256 != backupHash(content) || saved.GuardSHA256 != access.guardSHA256 || len(saved.Before) == 0 || len(saved.After) == 0 || len(saved.BucketBefore) == 0 || len(saved.BucketAfter) == 0 {
					t.Fatal("incomplete proof")
				}
			} else if err == nil || descriptor.Generation != 0 || len(proof) != 0 || !until.IsZero() {
				t.Fatal("invalid readback accepted", fault, err)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			calls := commandLog(t, sdk)[count:]
			if fault == "none" || fault == "refreshed-access" {
				joined := strings.Join(calls, "\n")
				expectedLegacy := 2
				if native {
					expectedLegacy = 0
				}
				if native && (bucketCalls != 2 || guardCalls != 2 || metadataCalls != 2) {
					t.Fatal("native bracket missing")
				}
				if strings.Count(joined, "sdk-lock-identity") != expectedLegacy || strings.Count(joined, "sdk-owner-metadata") != expectedLegacy || strings.Count(joined, "storage buckets describe ") != expectedLegacy {
					t.Fatal("missing read brackets", joined)
				}
				cats := 0
				for _, line := range calls {
					if strings.HasPrefix(line, "storage cat ") {
						cats++
						if !strings.Contains(line, pinned) || !strings.Contains(line, "--account="+a.Scope().Account) || !strings.Contains(line, "--project="+a.Scope().Project) {
							t.Fatal("unpinned or unscoped media read")
						}
					}
				}
				if cats != 1 {
					t.Fatal("media not verified")
				}
			}
			if (fault == "original-expired-during-insert" || fault == "changed-refresh-guard" || fault == "expired-refresh" || fault == "missing-custody" || fault == "missing-access" || fault == "access-after-dispatch" || fault == "content-substitution" || fault == "expired" || fault == "canceled") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			if native {
				joined := strings.Join(calls, "\n")
				if strings.Contains(joined, "storage buckets describe ") || strings.Contains(joined, "sdk-lock-identity") || strings.Contains(joined, "sdk-owner-metadata") {
					t.Fatal("legacy bucket, object or guard fallback")
				}
				if (fault == "denied" || fault == "metadata-quota" || fault == "metadata-unavailable" || fault == "metadata-canceled") && metadataCalls != 1 {
					t.Fatal("failed metadata read replayed", metadataCalls)
				}
				if strings.HasPrefix(fault, "bucket-") && fault != "bucket-replacement" && bucketCalls != 1 {
					t.Fatal("failed bucket read replayed")
				}
			}
			for _, line := range calls {
				for _, verb := range []string{" create ", " update ", " delete ", " cp "} {
					if strings.Contains(line, verb) {
						t.Fatal("verification mutated provider")
					}
				}
			}
		})
	}
}
