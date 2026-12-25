// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"go.mongodb.org/mongo-driver/v2/bson"
	"testing"
)

func pitrReply(d ...bson.D) bson.D {
	return changeStorageField(storageReply(d...), []string{"cursor", "ns"}, "admin.pbmPITRChunks")
}
func pitrFixture(t *testing.T) (Identity, BackupSnapshot, bson.D) {
	t.Helper()
	desired, want, doc, hello, id, now := backupFixture(t)
	backup, err := parseBackupSnapshot(rawBSON(t, backupReply(doc)), rawBSON(t, hello), id, desired, want, now)
	if err != nil {
		t.Fatal(err)
	}
	start, end := backup.LastWrite, Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
	chunk := bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "rs", Value: id.ReplicaSet}, {Key: "fname", Value: pitrChunkFile(id.ReplicaSet, start, end)}, {Key: "compression", Value: "s2"}, {Key: "start_ts", Value: bson.Timestamp{T: start.Seconds, I: start.Increment}}, {Key: "end_ts", Value: bson.Timestamp{T: end.Seconds, I: end.Increment}}, {Key: "size", Value: int64(128)}}
	return id, backup, chunk
}
func TestPITRBridgeRejectsGapsAndForeignMetadata(t *testing.T) {
	id, backup, chunk := pitrFixture(t)
	for _, fault := range []string{"valid", "missing", "increment gap", "before completion", "ends at anchor", "future", "wrong replica", "path traversal", "compression", "size type", "zero size", "duplicate", "unknown", "two", "cursor", "namespace"} {
		t.Run(fault, func(t *testing.T) {
			d := append(bson.D(nil), chunk...)
			switch fault {
			case "increment gap":
				d = setField(d, "start_ts", bson.Timestamp{T: backup.LastWrite.Seconds, I: backup.LastWrite.Increment + 1})
			case "ends at anchor":
				d = setField(d, "end_ts", bson.Timestamp{T: backup.LastWrite.Seconds, I: backup.LastWrite.Increment})
			case "before completion":
				end := Timestamp{Seconds: uint32(backup.CompletedAt.Unix() - 1), Increment: 1}
				d = setField(d, "end_ts", bson.Timestamp{T: end.Seconds, I: end.Increment})
				d = setField(d, "fname", pitrChunkFile(id.ReplicaSet, backup.LastWrite, end))
			case "future":
				d = setField(d, "end_ts", bson.Timestamp{T: uint32(backup.ObservedAt.Unix() + 31), I: 1})
			case "wrong replica":
				d = setField(d, "rs", "foreign")
			case "path traversal":
				d = setField(d, "fname", "../foreign")
			case "compression":
				d = setField(d, "compression", "gzip")
			case "size type":
				d = setField(d, "size", float64(128))
			case "zero size":
				d = setField(d, "size", int64(0))
			case "duplicate":
				d = append(d, bson.E{Key: "size", Value: int64(128)})
			case "unknown":
				d = append(d, bson.E{Key: "secret", Value: "synthetic"})
			}
			raw := pitrReply(d)
			switch fault {
			case "missing":
				raw = pitrReply()
			case "two":
				raw = pitrReply(d, d)
			case "cursor":
				raw = changeStorageField(raw, []string{"cursor", "id"}, int64(4))
			case "namespace":
				raw = changeStorageField(raw, []string{"cursor", "ns"}, "admin.foreign")
			}
			got, err := parsePITRBridge(rawBSON(t, raw), id, backup, Timestamp{Seconds: uint32(backup.ObservedAt.Unix()), Increment: 2})
			if (err == nil) != (fault == "valid" || fault == "missing" || fault == "before completion") {
				t.Fatal("decision", err)
			}
			if fault == "valid" && (!got.Found || got.End.Seconds == 0 || got.MetadataSHA256 == "") {
				t.Fatal("missing bridge")
			}
			if fault == "missing" && got.Found {
				t.Fatal("missing became success")
			}
		})
	}
}
func TestPITRBridgeBracketsOriginalBackupAndReadsOnly(t *testing.T) {
	for _, fault := range []string{"valid", "missing", "chunk drift", "backup drift", "read error", "cancel", "clock regression"} {
		t.Run(fault, func(t *testing.T) {
			desired, want, doc, hello, id, _ := backupFixture(t)
			_, _, chunk := pitrFixture(t)
			// The independent fixture shares the same replica and second, but derive the
			// exact anchor from this backup document, not a caller-supplied timestamp.
			anchor, _ := timestamp(rawBSON(t, doc).Lookup("last_write_ts"))
			end, ok := timestamp(rawBSON(t, hello).Lookup("$clusterTime", "clusterTime"))
			if !ok {
				t.Fatal("clock fixture")
			}
			end.Increment = 1
			chunk = setField(chunk, "start_ts", bson.Timestamp{T: anchor.Seconds, I: anchor.Increment})
			chunk = setField(chunk, "fname", pitrChunkFile(id.ReplicaSet, anchor, end))
			chunk = setField(chunk, "end_ts", bson.Timestamp{T: end.Seconds, I: end.Increment})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, chunks := 0, 0
			result, err := observePBMPITRBridge(ctx, id, desired, want, func(ctx context.Context, c bson.D) (bson.Raw, error) {
				switch c[0].Key {
				case "hello":
					h := hello
					if fault == "clock regression" && chunks == 2 {
						h = setField(h, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: end.Seconds - 1, I: 2}}})
					}
					return rawBSON(t, h), nil
				case "find":
					switch c[0].Value {
					case "pbmBackups":
						reads++
						d := doc
						if fault == "backup drift" && reads > 2 {
							d = setField(d, "_id", bson.NewObjectID())
						}
						return rawBSON(t, backupReply(d)), nil
					case "pbmPITRChunks":
						chunks++
						q := rawBSON(t, c)
						if !integer(q.Lookup("limit"), 2) || !integer(q.Lookup("batchSize"), 2) || !q.Lookup("singleBatch").Boolean() || !textIs(q.Lookup("readConcern", "level"), "majority") {
							t.Fatal("unbounded query")
						}
						if !q.Lookup("filter", "start_ts", "$lte").Equal(rawBSON(t, doc).Lookup("last_write_ts")) {
							t.Fatal("foreign anchor")
						}
						if fault == "read error" {
							return nil, errBackupObservation
						}
						if fault == "cancel" {
							cancel()
						}
						if fault == "missing" {
							return rawBSON(t, pitrReply()), nil
						}
						d := chunk
						if fault == "chunk drift" && chunks == 2 {
							d = setField(d, "_id", bson.NewObjectID())
						}
						return rawBSON(t, pitrReply(d)), nil
					}
				}
				t.Fatal("unexpected mutation or collection", c[0].Key)
				return nil, errBackupObservation
			})
			if (err == nil) != (fault == "valid" || fault == "missing") {
				t.Fatal("decision", err)
			}
			if fault == "valid" && (!result.Found || reads != 4 || chunks != 2) {
				t.Fatal("missing bracket")
			}
			if fault == "missing" && result.Found {
				t.Fatal("missing accepted")
			}
			if fault == "read error" && chunks != 1 {
				t.Fatal("read retried")
			}
		})
	}
}
