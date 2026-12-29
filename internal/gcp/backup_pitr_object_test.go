// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestBackupPITRObjectMetadataRefusesDrift(t *testing.T) {
	// A field outside the requested mask cannot come from the API (the service
	// applies the mask), so the legacy "unknown" output mode has no equivalent.
	for _, fault := range []string{"valid", "missing", "generation", "size", "checksum", "encoding", "deleted", "null", "bucket drift", "foreign bridge", "permission", "canceled", "bytes valid", "bytes corrupt", "bytes short", "bytes replaced", "bytes budget", "bytes decoded", "bytes uncompressed", "bytes adapter", "bytes adapter foreign", "bytes adapter budget", "bytes adapter long", "bytes adapter expired", "bytes adapter rollback", "bytes adapter stale", "bytes adapter long replaced", "bytes adapter late expiry", "bytes adapter late window", "stale", "bytes window", "bytes window foreign", "bytes window budget", "bytes window corrupt", "bytes window short", "bytes window oversized", "bytes window decoded", "bytes window replaced", "bytes window stale", "bytes window expired", "bytes window rollback", "bytes window long"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = time.Minute
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			r, bucket, bw := backupBucketFixture(t, BackupHome)
			pinned, _, _, _, _, _ := pbmProtectionFixture(t)
			r.Configuration = pinned.Home.Configuration
			r.ProjectNumber = "123456789"
			bw["projectNumber"] = r.ProjectNumber
			now := bucket.TimeCreated.Add(time.Minute)
			c.clock = func() time.Time { return now }
			desired, err := host.RenderProvisionedPBMStorage(r.Configuration)
			if err != nil {
				t.Fatal(err)
			}
			var m struct {
				Spec struct {
					MongoDB struct{ ReplicaSet string }
					PBM     struct{ Prefix string }
				}
			}
			if json.Unmarshal(r.Configuration.Manifest().JSON(), &m) != nil {
				t.Fatal("manifest")
			}
			anchor := hostmongo.Timestamp{Seconds: uint32(now.Unix() - 10), Increment: 1}
			completed := hostmongo.BackupSnapshot{ConfigurationSHA256: desired.SHA256(), LastWrite: anchor, ObservedAt: now.Add(-time.Second)}
			bridge := hostmongo.PITRBridge{Backup: completed, Found: true, MetadataID: strings.Repeat("1", 24), MetadataSHA256: strings.Repeat("a", 64), Start: anchor, End: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, Size: 128, ObservedAt: now}
			bridge.Backup.ObservedAt = now
			if strings.HasPrefix(fault, "bytes window") {
				// The selected tail must be later than the first post-base bridge.
				anchor.Seconds += 5
				bridge.Start = anchor
			}
			start := time.Unix(int64(anchor.Seconds), 0).UTC()
			bridge.File = fmt.Sprintf("pbmPitr/%s/%s/%s-1.%s-1.oplog.s2", m.Spec.MongoDB.ReplicaSet, start.Format("20060102"), start.Format("20060102150405"), now.Format("20060102150405"))
			name := m.Spec.PBM.Prefix + "/" + bridge.File
			// PBM records the decoded length (bridge.Size); the object is its s2 stream.
			stored := pbmTestChunk([]byte(strings.Repeat("x", 128)))
			storedSize := int64(len(stored))
			object := map[string]any{"bucket": bucket.Identity.Name, "name": name, "generation": "1234567890123456", "metageneration": "1", "size": fmt.Sprint(storedSize), "crc32c": pitrTestCRC(stored), "timeCreated": now.Format(time.RFC3339Nano), "updated": now.Format(time.RFC3339Nano)}
			if fault == "bytes uncompressed" {
				raw := []byte(strings.Repeat("x", 128))
				object["size"], object["crc32c"] = "128", pitrTestCRC(raw)
			}
			first := string(backupBucketJSON(t, object))
			switch fault {
			case "generation":
				object["generation"] = "1234567890123457"
			case "size":
				object["size"] = fmt.Sprint(pbmChunkStoredLimit(bridge.Size) + 1)
			case "checksum":
				object["crc32c"] = "AQAAAA=="
			case "encoding":
				object["contentEncoding"] = "gzip"
			case "deleted":
				object["softDeleteTime"] = now.Format(time.RFC3339Nano)
			case "unknown":
				object["extra"] = true
			case "null":
				object["contentEncoding"] = nil
			case "foreign bridge":
				bridge.File = "../foreign"
			case "stale":
				c.clock = func() time.Time { return now.Add(31 * time.Second) }
			}
			second := string(backupBucketJSON(t, object))
			if fault == "missing" {
				second = "{}"
			}
			key := "storage_objects_describe_gs:__" + strings.ReplaceAll(bucket.Identity.Name+"/"+name, "/", "_")
			third := second
			if fault == "bytes replaced" || fault == "bytes adapter long replaced" || fault == "bytes window replaced" {
				object["generation"] = "1234567890123457"
				third = string(backupBucketJSON(t, object))
			}
			scriptResponseSequence(t, sdk, key, first, second, third, third)
			if fault == "permission" {
				scriptResponse(t, sdk, key+".1", "", 1)
			}
			bucketKey := "storage_buckets_describe_gs:__" + bucket.Identity.Name
			bucketFirst := string(backupBucketJSON(t, bw))
			if fault == "bucket drift" {
				bw["metageneration"] = "4"
			}
			scriptResponseSequence(t, sdk, bucketKey, bucketFirst, string(backupBucketJSON(t, bw)), string(backupBucketJSON(t, bw)), string(backupBucketJSON(t, bw)))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			var got BackupPITRObjectObservation
			if strings.HasPrefix(fault, "bytes ") {
				payload := string(stored)
				switch fault {
				case "bytes corrupt", "bytes window corrupt":
					payload = string(pbmTestChunk([]byte(strings.Repeat("y", 128))))
				case "bytes short", "bytes window short":
					payload = payload[:len(payload)-1]
				case "bytes window oversized":
					payload += "x"
				case "bytes uncompressed":
					payload = strings.Repeat("x", 128)
				case "bytes decoded", "bytes window decoded":
					// The stored object is intact but decodes to more than PBM recorded.
					bridge.Size = 127
				}
				scriptResponse(t, sdk, "storage_cat_gs:__"+strings.ReplaceAll(bucket.Identity.Name+"/"+name, "/", "_")+"#1234567890123456", payload, 0)
				cap := storedSize
				if fault == "bytes uncompressed" {
					cap = 128
				}
				if fault == "bytes budget" || fault == "bytes adapter budget" || fault == "bytes window budget" {
					cap = storedSize - 1
				}
				if strings.HasPrefix(fault, "bytes window") {
					testPITRWindowEndVerification(t, c, sdk, r, bucket, completed, bridge, m.Spec.MongoDB.ReplicaSet, name, cap, fault, now)
					return
				}
				if strings.HasPrefix(fault, "bytes adapter") {
					window := hostmongo.PITRWindow{Backup: completed, ReplicaSet: m.Spec.MongoDB.ReplicaSet, Chunks: 1, Bytes: bridge.Size, End: bridge.End, IndexSHA256: strings.Repeat("b", 64), ClusterTime: bridge.End, ObservedAt: now}
					window.Backup.ObservedAt = now
					in := hostoperation.PITRVerificationInput{Completed: completed, Bridge: bridge, Window: window}
					if fault == "bytes adapter foreign" {
						in.Window.ReplicaSet = "foreign"
					}
					if fault == "bytes adapter late window" {
						// The bridge was 25 s old when the window was observed and the
						// window is 20 s old at the start: 45 s in all is accepted, because
						// the bridge's age is judged at the window (live attempt 142).
						in.Completed.ObservedAt = now.Add(-time.Minute)
						in.Bridge.ObservedAt, in.Bridge.Backup.ObservedAt = now.Add(-25*time.Second), now.Add(-25*time.Second)
						c.clock = func() time.Time { return now.Add(20 * time.Second) }
					}
					if fault == "bytes adapter long" || fault == "bytes adapter expired" || fault == "bytes adapter rollback" || fault == "bytes adapter stale" || fault == "bytes adapter long replaced" || fault == "bytes adapter late expiry" {
						c.clock = func() time.Time {
							if fault == "bytes adapter stale" {
								return now.Add(31 * time.Second)
							}
							log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
							if strings.Contains(string(log), "storage cat ") {
								if fault == "bytes adapter late expiry" && strings.Count(string(log), "storage objects describe ") >= 3 {
									return now.Add(time.Minute)
								}
								switch fault {
								case "bytes adapter expired":
									return now.Add(time.Minute)
								case "bytes adapter rollback":
									return now.Add(5 * time.Second)
								default:
									return now.Add(40 * time.Second)
								}
							}
							if strings.Contains(string(log), "storage objects describe ") {
								return now.Add(15 * time.Second)
							}
							return now
						}
					}
					verifier, e := c.NewPITRByteVerifier("operator@example.invalid", r, bucket, cap)
					if e != nil {
						t.Fatal(e)
					}
					proof, e := verifier.VerifyPITRBytes(ctx, in)
					success := fault == "bytes adapter" || fault == "bytes adapter long" || fault == "bytes adapter late window"
					if (e == nil) != success {
						t.Fatal("adapter decision", e)
					}
					if e == nil && (!proof.Matches(in, c.clock().UTC()) || proof.Object != name || proof.Generation != "1234567890123456" || proof.Size != storedSize || proof.DecodedSize != 128) {
						t.Fatal("adapter lost original object binding")
					}
					commands, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
					if e != nil && proof != (hostoperation.PITRByteVerification{}) {
						t.Fatal("failure returned verification evidence")
					}
					if (fault == "bytes adapter foreign" || fault == "bytes adapter stale") && len(commands) != 0 {
						t.Fatal("invalid input invoked SDK")
					}
					if fault == "bytes adapter budget" && strings.Contains(string(commands), "storage cat") {
						t.Fatal("over-budget object downloaded")
					}
					if fault == "bytes adapter expired" || fault == "bytes adapter rollback" {
						if strings.Count(string(commands), "storage cat") != 1 || strings.Count(string(commands), "storage objects describe") != 2 {
							t.Fatal("expired or regressed operation performed further reads")
						}
					}
					if fault == "bytes adapter late expiry" && strings.Count(string(commands), "storage objects describe") != 3 {
						t.Fatal("provider reread renewed the original budget")
					}
					if fault == "bytes adapter long replaced" && strings.Count(string(commands), "storage objects describe") != 4 {
						t.Fatal("long read did not freshly check provider generation")
					}

					if e == nil && (strings.Count(string(commands), "storage cat") != 1 || strings.Count(string(commands), "storage objects describe") != 4) {
						t.Fatal("adapter did not exercise SDK bytes and metadata brackets")
					}
					return
				}
				proof, e := c.VerifyBackupPITRBytes(ctx, "operator@example.invalid", r, bucket, completed, bridge, c.clock().UTC(), cap)
				got, err = proof.Metadata, e
				if e == nil && len(proof.SHA256) != 64 {
					t.Fatal("missing verified SHA256")
				}
			} else {
				got, err = c.ObserveBackupPITRObject(ctx, "operator@example.invalid", r, bucket, completed, bridge)
			}
			if (err == nil) != (fault == "valid" || fault == "bytes valid") {
				commands, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
				t.Fatalf("object decision: %v; commands: %s", err, commands)
			}
			commands, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
			log := string(commands)
			if fault == "bytes budget" && strings.Contains(log, "storage cat") {
				t.Fatal("over-budget object downloaded")
			}
			if fault == "foreign bridge" || fault == "canceled" || fault == "stale" {
				if len(commands) != 0 {
					t.Fatal("invalid request invoked provider")
				}
			} else {
				if !strings.HasPrefix(fault, "bytes ") && strings.Contains(log, "storage cat") {
					t.Fatal("metadata observation downloaded payload")
				}
				if fault == "bytes valid" && (strings.Count(log, "storage cat") != 1 || strings.Count(log, "storage objects describe") != 4) {
					t.Fatal("missing bounded download bracket")
				}
				for _, verb := range []string{" create ", " update ", " delete ", " cp "} {
					if strings.Contains(log, verb) {
						t.Fatal("metadata read mutated or downloaded data")
					}
				}
				if fault == "valid" && strings.Count(log, "storage objects describe") != 2 {
					t.Fatal("missing object bracket")
				}
			}
			if fault == "valid" && (got.Object != name || got.Size != storedSize || got.CRC32C != pitrTestCRC(stored) || got.BridgeSHA256 == "" || got.BucketSettingsSHA256 == "") {
				t.Fatal("missing binding")
			}
		})
	}
}
