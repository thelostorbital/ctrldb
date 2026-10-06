// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func chunkReply(docs ...bson.D) bson.D {
	return changeStorageField(storageReply(docs...), []string{"cursor", "ns"}, "admin.pbmPITRChunks")
}

func TestProtectionStatusReadsNewestBackupAndChunk(t *testing.T) {
	faults := []string{"valid", "no backup", "no chunk", "foreign backup", "pending backup", "two backups", "foreign chunk", "future chunk", "wrong chunk file", "chunk namespace", "clock regression", "not primary", "read error", "canceled"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			desired, want, doc, hello, id, _ := backupFixture(t)
			last, _ := timestamp(rawBSON(t, doc).Lookup("last_write_ts"))
			clock, _ := timestamp(rawBSON(t, hello).Lookup("$clusterTime", "clusterTime"))
			chunk := windowChunk(id, last, clock, 256)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hellos := 0
			got, err := observePBMProtectionStatus(ctx, id, desired, func(ctx context.Context, c bson.D) (bson.Raw, error) {
				q := rawBSON(t, c)
				switch c[0].Key {
				case "hello":
					hellos++
					reply := hello
					if fault == "clock regression" && hellos == 2 {
						reply = setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: clock.Seconds - 60, I: 1}}})
					}
					if fault == "not primary" && hellos == 2 {
						reply = setField(hello, "isWritablePrimary", false)
					}
					return rawBSON(t, reply), nil
				case "find":
					if !textIs(q.Lookup("readConcern", "level"), "majority") || !integer(q.Lookup("limit"), 1) {
						t.Fatal("unbounded protection read")
					}
					if textIs(q.Lookup("find"), "pbmBackups") {
						if q.Lookup("projection", "store").Validate() == nil || !textIs(q.Lookup("filter", "status"), "done") {
							t.Fatal("backup read may fetch storage credentials or unfinished backups")
						}
						if fault == "read error" {
							return nil, errBackupObservation
						}
						d := doc
						switch fault {
						case "no backup":
							return rawBSON(t, backupReply()), nil
						case "foreign backup":
							d = changeStorageField(d, []string{"store", "gcs", "bucket"}, "foreign-bucket")
						case "pending backup":
							d = setField(d, "status", "running")
						case "two backups":
							return rawBSON(t, backupReply(d, d)), nil
						}
						return rawBSON(t, backupReply(d)), nil
					}
					if !textIs(q.Lookup("find"), "pbmPITRChunks") || !textIs(q.Lookup("filter", "rs"), id.ReplicaSet) {
						t.Fatal("unexpected read", c)
					}
					if fault == "canceled" {
						cancel()
					}
					c := chunk
					switch fault {
					case "no chunk":
						return rawBSON(t, chunkReply()), nil
					case "foreign chunk":
						c = setField(c, "rs", "other")
					case "future chunk":
						c = windowChunk(id, last, Timestamp{Seconds: clock.Seconds + 60, Increment: 1}, 256)
					case "wrong chunk file":
						c = setField(c, "fname", "pbmPitr/"+strings.Repeat("x", 8))
					case "chunk namespace":
						return rawBSON(t, backupReply(c)), nil
					}
					return rawBSON(t, chunkReply(c)), nil
				}
				t.Fatal("unexpected command", c)
				return nil, nil
			})
			switch fault {
			case "valid":
				if err != nil || got.Newest == nil || got.Newest.Name != want.Name || got.PITREnd != clock || got.ClusterTime != clock || got.ObservedAt.IsZero() {
					t.Fatal("valid protection status rejected", err, got)
				}
			case "no backup":
				if err != nil || got.Newest != nil || got.PITREnd != clock {
					t.Fatal("absent backup not reported as absent", err)
				}
			case "no chunk":
				if err != nil || got.Newest == nil || got.PITREnd != (Timestamp{}) {
					t.Fatal("absent PITR not reported as absent", err)
				}
			default:
				if err == nil || got.Newest != nil || got.PITREnd != (Timestamp{}) {
					t.Fatal("unsafe protection status accepted", fault)
				}
			}
		})
	}
}
