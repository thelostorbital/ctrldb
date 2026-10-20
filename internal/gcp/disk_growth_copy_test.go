// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthRecoveryMetadata(t *testing.T, review provision.RestoreReview, replica string) ([]byte, retentionObject) {
	t.Helper()
	m, o, _ := retentionMetadataFixture()
	last := review.Backup.LastWriteSeconds
	m.OPID, m.Name = strings.TrimPrefix(review.Backup.Name, "ctrldb-"), review.Backup.Name
	m.Start, m.Completed = int64(last)-30, int64(last)+30
	m.First, m.Last = retentionPBMTime{last - 20, 1}, retentionPBMTime{last, 0}
	m.Size, m.Uncompressed = 400, 400
	m.Store.GCS.Bucket, m.Store.GCS.Prefix = review.Source.Bucket, strings.TrimSuffix(review.Source.Prefix, "/")
	m.Replsets[0] = retentionPBMMember{Name: replica, Node: review.Source.Member, PBMVersion: m.PBMVersion, MongoVersion: m.MongoVersion, Status: "done", Start: m.Start, Completed: m.Completed, First: m.First, Last: m.Last, Size: 400, Uncompressed: 400}
	m.Replsets[0].BackupName = review.Backup.Name + "/" + replica + "/metadata.json"
	m.Replsets[0].OplogName = review.Backup.Name + "/" + replica + "/oplog"
	o.Name, o.Generation, o.TimeCreated = review.Backup.MetadataObject, review.Backup.MetadataGeneration, review.Backup.MetadataCreated.Format(time.RFC3339Nano)
	return retentionMetadataBytes(t, m, o)
}

func growthRecoveryCopies(t *testing.T, s *diskGrowthSource, a control.DeploymentApproval, at time.Time) []byte {
	t.Helper()
	review, err := a.ReviewedRestore()
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := review.Target()
	if err != nil {
		t.Fatal(err)
	}
	prefix := strings.TrimSuffix(review.Source.Prefix, "/") + "/"
	var manifest struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	if json.Unmarshal(target.Configuration.Manifest().JSON(), &manifest) != nil {
		t.Fatal("replica fixture")
	}
	replica := manifest.Spec.MongoDB.ReplicaSet
	metadata, object := growthRecoveryMetadata(t, review, replica)
	start := time.Unix(int64(review.Backup.LastWriteSeconds), 0).UTC()
	chunk := prefix + "pbmPitr/" + replica + "/" + start.Format("20060102") + "/" + start.Format("20060102150405") + "-0." + start.Add(2*time.Minute).Format("20060102150405") + "-0.oplog.s2"
	listing := growthRestoreCopyListing{"RestoreCopyListingV1", []RestoreObject{
		{Bucket: review.Source.Bucket, Name: review.Backup.MetadataObject, Size: object.Size, CRC32C: object.CRC32C, Generation: review.Backup.MetadataGeneration, TimeCreated: review.Backup.MetadataCreated},
		{Bucket: review.Source.Bucket, Name: prefix + review.Backup.Name + "/" + replica + "/metadata.json", Size: "400", CRC32C: pitrTestCRC(bytes.Repeat([]byte("x"), 400)), Generation: "457", TimeCreated: review.Backup.MetadataCreated.Add(-time.Second)},
		{Bucket: review.Source.Bucket, Name: chunk, Size: "500", CRC32C: pitrTestCRC(bytes.Repeat([]byte("x"), 500)), Generation: "458", TimeCreated: review.Backup.MetadataCreated},
	}, int64(len(metadata)) + 900}
	verified := growthRestoreCopyVerified{Schema: "RestoreCopyVerifiedV1"}
	opPrefix := "deployment-operation-" + review.OperationID
	growthSourceWrite(t, s.directory, opPrefix+".restore-copy-listing.json", listing)
	for i, original := range listing.Objects {
		copied := original
		copied.Bucket = target.Bucket
		copied.Generation = strconv.Itoa(900 + i)
		copied.TimeCreated = at.Add(-time.Second)
		verified.Copied = append(verified.Copied, copied)
		request := restoreStorageTarget{Account: review.Account, Project: review.Project, Kind: "copy", Bucket: review.Source.Bucket, Prefix: prefix, Name: original.Name, Generation: original.Generation, Destination: target.Bucket}
		name := fmt.Sprintf("%s.restore-copy-%05d", opPrefix, i+1)
		owner := growthSourceOwner(t, a, at.Add(-2*time.Second))
		growthSourceWrite(t, s.directory, name+"-intent.json", growthRestoreCreateIntent{"RestoreCreateIntentV1", restoreInsert{Storage: &request}, owner})
		reply := restoreStorageReply{restoreStorageTarget: request, Schema: "RestoreStorageV1", Copy: &copied}
		// Provider output omits empty optional fields; it is not the journal's
		// canonical struct encoding, which would include explicit null values.
		response := growthSourceJSON(t, map[string]any{"schema": reply.Schema, "account": request.Account, "project": request.Project, "kind": request.Kind, "bucket": request.Bucket, "prefix": request.Prefix, "name": request.Name, "generation": request.Generation, "destination": request.Destination, "copy": copied})
		growthSourceWrite(t, s.directory, name+"-result.json", growthRestoreCreateResult{response, true, at.Add(-time.Second), at.Add(-time.Second)})
	}
	growthSourceWrite(t, s.directory, opPrefix+".restore-copy-verified.json", verified)
	bucket := growthSourceJSON(t, map[string]any{"id": target.Bucket, "name": target.Bucket, "projectNumber": review.ProjectNumber, "generation": "789", "metageneration": "2", "timeCreated": at.Add(-2 * time.Second), "location": "US-CENTRAL1", "softDeletePolicy": map[string]any{"retentionDurationSeconds": "0"}, "versioning": map[string]any{"enabled": false}})
	return growthSourceWrite(t, s.directory, "restore-host-session-"+review.OperationID+".storage-protection.json", restoreCopyProtection{"RestoreCopyProtectionV1", json.RawMessage(bucket), verified.Copied})
}

func TestDiskGrowthRecoveryRejectsBrokenCopyLineage(t *testing.T) {
	source, op, now := growthRecoveryFixture(t)
	evidence, err := readDiskGrowthRecovery(source, op, now)
	if err != nil || len(evidence.originalObjects) != 3 || evidence.originalObjects[0].Generation != evidence.review.Backup.MetadataGeneration {
		t.Fatal("original copied generations not recovered", err)
	}
	prefix := "deployment-operation-" + op
	for _, fault := range []string{"listing total", "listing overflow", "listing missing", "listing duplicate", "listing generation", "listing metadata time", "listing crc", "verified generation", "intent generation", "intent source", "intent destination", "intent account", "intent extra mutation", "intent ownership", "result failed", "result late", "result before dispatch", "result copy generation", "result source generation", "result unknown", "result missing"} {
		t.Run(fault, func(t *testing.T) {
			name := prefix + ".restore-copy-00001-result.json"
			switch {
			case strings.HasPrefix(fault, "listing"):
				name = prefix + ".restore-copy-listing.json"
			case strings.HasPrefix(fault, "verified"):
				name = prefix + ".restore-copy-verified.json"
			case strings.HasPrefix(fault, "intent"):
				name = prefix + ".restore-copy-00001-intent.json"
			}
			path := filepath.Join(source.directory.Path(), name)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore copy fixture")
				}
			}()
			var next any
			switch {
			case strings.HasPrefix(fault, "listing"):
				var v growthRestoreCopyListing
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("listing fixture")
				}
				switch fault {
				case "listing total":
					v.Bytes++
				case "listing overflow":
					v.Objects[0].Size = "9223372036854775807"
				case "listing missing":
					v.Objects = v.Objects[1:]
				case "listing duplicate":
					v.Objects[1] = v.Objects[0]
				case "listing generation":
					v.Objects[0].Generation = "999"
				case "listing metadata time":
					v.Objects[0].TimeCreated = v.Objects[0].TimeCreated.Add(time.Second)
				case "listing crc":
					v.Objects[0].CRC32C = "AQAAAA=="
				}
				next = v
			case strings.HasPrefix(fault, "verified"):
				var v growthRestoreCopyVerified
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("verified fixture")
				}
				v.Copied[0].Generation = "999"
				next = v
			case strings.HasPrefix(fault, "intent"):
				var v growthRestoreCreateIntent
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("intent fixture")
				}
				switch fault {
				case "intent generation":
					v.Insert.Storage.Generation = "999"
				case "intent source":
					v.Insert.Storage.Bucket = "another-source"
				case "intent destination":
					v.Insert.Storage.Destination = "another-destination"
				case "intent account":
					v.Insert.Storage.Account = "another@example.invalid"
				case "intent extra mutation":
					v.Insert.Identity = &sdkIdentityInsertTarget{}
				case "intent ownership":
					v.Ownership = json.RawMessage(`{}`)
				}
				next = v
			default:
				var v growthRestoreCreateResult
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("result fixture")
				}
				switch fault {
				case "result failed":
					v.Succeeded = false
				case "result late":
					v.Received = now
				case "result before dispatch":
					v.Received = v.Sent.Add(-time.Second)
				case "result copy generation":
					v.Response = bytes.Replace(v.Response, []byte(`"generation":"900"`), []byte(`"generation":"999"`), 1)
				case "result source generation":
					old := []byte(`"generation":"` + evidence.review.Backup.MetadataGeneration + `"`)
					v.Response = bytes.Replace(v.Response, old, []byte(`"generation":"999"`), 1)
				case "result unknown":
					v.Response = append([]byte(`{"unexpected":true,`), v.Response[1:]...)
				}
				next = v
			}
			if fault == "result missing" {
				if os.Remove(path) != nil {
					t.Fatal("remove copy result")
				}
			} else {
				changed := growthSourceJSON(t, next)
				if bytes.Equal(changed, original) || os.WriteFile(path, changed, 0600) != nil {
					t.Fatal("unchanged fault fixture")
				}
			}
			if evidence.records.unchanged() {
				t.Fatal("copy lineage not retained in recovery custody")
			}
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil || !strings.Contains(err.Error(), "original backup copy generations") {
				t.Fatal("broken copy lineage did not fail its gate", err)
			}
		})
	}
}
