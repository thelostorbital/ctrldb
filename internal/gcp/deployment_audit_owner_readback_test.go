// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestAuditOwnerReadbackRequiresExactOriginalObjectAndGuard(t *testing.T) {
	for _, fault := range []string{"none", "refreshed-access", "changed-refresh-guard", "expired-refresh", "original-expired-during-insert", "replacement", "disappeared", "metadata-change", "corrupt-media", "bucket-replacement", "guard-drift", "guard-missing", "identity-drift", "denied", "response-substitution", "content-substitution", "expired", "clock-regression", "access-after-dispatch", "missing-access", "missing-custody", "canceled"} {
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
			wire["crc32c_hash"] = wire["crc32c"]
			delete(wire, "crc32c")
			delete(wire, "contentType")
			encode := func() string {
				raw, err := json.Marshal([]map[string]any{wire})
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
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
			if fault == "denied" {
				script += "printf SYNTHETIC_SECRET >&2; exit 23\n"
			}
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(python)
			if err != nil {
				t.Fatal(err)
			}
			runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
			bucketAfter := string(bucket.response)
			if fault == "bucket-replacement" {
				bucketAfter = strings.ReplaceAll(bucketAfter, "1234567890123456", "1234567890123457")
			}
			scriptResponseSequence(t, sdk, "storage_buckets_describe_gs:__"+bucket.original.Identity.Name, string(bucket.response), bucketAfter)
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
				if strings.Count(joined, "sdk-lock-identity") != 2 || strings.Count(joined, "sdk-owner-metadata") != 2 || strings.Count(joined, "storage buckets describe ") != 2 {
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
