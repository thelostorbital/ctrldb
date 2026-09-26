// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"go.mongodb.org/mongo-driver/v2/bson"
	"math"
	"testing"
)

func windowChunk(id Identity, start, end Timestamp, size int64) bson.D {
	return bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "rs", Value: id.ReplicaSet}, {Key: "fname", Value: pitrChunkFile(id.ReplicaSet, start, end)}, {Key: "compression", Value: "s2"}, {Key: "start_ts", Value: bson.Timestamp{T: start.Seconds, I: start.Increment}}, {Key: "end_ts", Value: bson.Timestamp{T: end.Seconds, I: end.Increment}}, {Key: "size", Value: size}}
}
func TestPITRWindowRefusesGapsTruncationAndDrift(t *testing.T) {
	id, backup, _ := pitrFixture(t)
	anchor := backup.LastWrite
	middle := Timestamp{Seconds: anchor.Seconds + 4, Increment: 1}
	clock := Timestamp{Seconds: uint32(backup.ObservedAt.Unix()), Increment: 2}
	for _, fault := range []string{"valid", "empty", "overlap", "increment gap", "later gap", "future", "wrong replica", "wrong file", "duplicate id", "duplicate file", "unknown", "negative size", "overflow", "unsorted", "cursor", "namespace", "too many", "bad upper"} {
		t.Run(fault, func(t *testing.T) {
			chunks := []bson.D{windowChunk(id, anchor, middle, 128), windowChunk(id, middle, clock, 256)}
			upper := clock
			switch fault {
			case "empty":
				chunks = nil
			case "overlap":
				chunks[1] = windowChunk(id, Timestamp{Seconds: middle.Seconds - 1, Increment: 1}, clock, 256)
			case "increment gap":
				chunks[0] = windowChunk(id, Timestamp{Seconds: anchor.Seconds, Increment: anchor.Increment + 1}, middle, 128)
			case "later gap":
				chunks[1] = windowChunk(id, Timestamp{Seconds: middle.Seconds, Increment: middle.Increment + 1}, clock, 256)
			case "future":
				chunks[1] = windowChunk(id, middle, Timestamp{Seconds: clock.Seconds + 1}, 256)
			case "wrong replica":
				chunks[1] = setField(chunks[1], "rs", "foreign")
			case "wrong file":
				chunks[1] = setField(chunks[1], "fname", "../escape")
			case "duplicate id":
				chunks[1] = setField(chunks[1], "_id", rawBSON(t, chunks[0]).Lookup("_id").ObjectID())
			case "duplicate file":
				chunks = append(chunks[:1], setField(chunks[0], "_id", bson.NewObjectID()))
			case "unknown":
				chunks[1] = setField(chunks[1], "extra", true)
			case "negative size":
				chunks[1] = setField(chunks[1], "size", int64(-1))
			case "overflow":
				chunks[0] = setField(chunks[0], "size", int64(math.MaxInt64))
			case "unsorted":
				chunks[0], chunks[1] = chunks[1], chunks[0]
			case "too many":
				for len(chunks) <= maxPITRWindowChunks {
					chunks = append(chunks, chunks[0])
				}
			case "bad upper":
				upper.Seconds++
			}
			reply := pitrReply(chunks...)
			if fault == "cursor" {
				reply = changeStorageField(reply, []string{"cursor", "id"}, int64(1))
			}
			if fault == "namespace" {
				reply = changeStorageField(reply, []string{"cursor", "ns"}, "admin.foreign")
			}
			got, err := parsePITRWindow(rawBSON(t, reply), id, backup, upper, clock)
			valid := fault == "valid" || fault == "empty" || fault == "overlap"
			if (err == nil) != valid {
				t.Fatal("window decision", err)
			}
			if fault == "empty" && (got.Chunks != 0 || got.End != anchor || got.Bytes != 0) {
				t.Fatal("missing range became coverage")
			}
			if (fault == "valid" || fault == "overlap") && (got.Chunks != 2 || got.End != clock || got.Bytes != 384 || len(got.IndexSHA256) != 64) {
				t.Fatal("incorrect range")
			}
		})
	}
}
func TestPITRWindowNativeReadSequence(t *testing.T) {
	for _, fault := range []string{"valid", "missing", "changed chunk", "changed backup", "canceled", "read error", "clock regression", "truncated", "count drift", "count error", "count canceled", "count overflow", "count malformed", "count int32", "count double", "count fraction", "count negative"} {
		t.Run(fault, func(t *testing.T) {
			desired, want, doc, hello, id, _ := backupFixture(t)
			anchor, _ := timestamp(rawBSON(t, doc).Lookup("last_write_ts"))
			clock, _ := timestamp(rawBSON(t, hello).Lookup("$clusterTime", "clusterTime"))
			chunk := windowChunk(id, anchor, clock, 128)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			chunks, backups, counts := 0, 0, 0
			got, err := observePBMPITRWindow(ctx, id, desired, want, func(ctx context.Context, c bson.D) (bson.Raw, error) {
				switch c[0].Key {
				case "count":
					counts++
					q := rawBSON(t, c)
					if !textIs(q.Lookup("count"), "pbmPITRChunks") || !integer(q.Lookup("limit"), maxPITRWindowChunks+1) || !textIs(q.Lookup("readConcern", "level"), "majority") {
						t.Fatal("unbounded count")
					}
					a, aok := timestamp(q.Lookup("query", "end_ts", "$gt"))
					u, uok := timestamp(q.Lookup("query", "start_ts", "$lte"))
					if !aok || !uok || a != anchor || u != clock || !textIs(q.Lookup("query", "rs"), id.ReplicaSet) {
						t.Fatal("different count predicate")
					}
					if fault == "count error" {
						return nil, errBackupObservation
					}
					if fault == "count canceled" {
						cancel()
					}
					n := int64(1)
					if fault == "missing" {
						n = 0
					}
					if fault == "truncated" || (fault == "count drift" && counts == 2) {
						n = 2
					}
					if fault == "count overflow" {
						n = maxPITRWindowChunks + 1
					}
					reply := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: n}}
					if fault == "count int32" {
						reply = setField(reply, "n", int32(n))
					}
					if fault == "count double" {
						reply = setField(reply, "n", float64(n))
					}
					if fault == "count fraction" {
						reply = setField(reply, "n", 1.5)
					}
					if fault == "count negative" {
						reply = setField(reply, "n", int64(-1))
					}
					if fault == "count malformed" {
						reply = setField(reply, "n", "1")
					}
					return rawBSON(t, reply), nil
				case "hello":
					h := hello
					if fault == "clock regression" && chunks == 2 {
						h = setField(h, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: clock.Seconds - 1, I: clock.Increment}}})
					}
					return rawBSON(t, h), nil
				case "find":
					switch c[0].Value {
					case "pbmBackups":
						backups++
						d := doc
						if fault == "changed backup" && backups > 2 {
							d = setField(d, "size", int64(4097))
						}
						return rawBSON(t, backupReply(d)), nil
					case "pbmPITRChunks":
						chunks++
						q := rawBSON(t, c)
						if !integer(q.Lookup("limit"), maxPITRWindowChunks+1) || !integer(q.Lookup("batchSize"), maxPITRWindowChunks+1) || !q.Lookup("singleBatch").Boolean() || !textIs(q.Lookup("readConcern", "level"), "majority") {
							t.Fatal("unbounded or nonmajority read")
						}
						a, ok := timestamp(q.Lookup("filter", "end_ts", "$gt"))
						if !ok || a != anchor {
							t.Fatal("wrong lower bound")
						}
						u, ok := timestamp(q.Lookup("filter", "start_ts", "$lte"))
						if !ok || u != clock {
							t.Fatal("wrong upper bound")
						}
						if !integer(q.Lookup("sort", "start_ts"), 1) || !integer(q.Lookup("sort", "end_ts"), 1) || !integer(q.Lookup("sort", "_id"), 1) {
							t.Fatal("unstable order")
						}
						if fault == "read error" {
							return nil, errBackupObservation
						}
						if fault == "canceled" {
							cancel()
						}
						if fault == "missing" {
							return rawBSON(t, pitrReply()), nil
						}
						d := chunk
						if fault == "changed chunk" && chunks == 2 {
							d = setField(d, "_id", bson.NewObjectID())
						}
						return rawBSON(t, pitrReply(d)), nil
					}
				}
				t.Fatal("unexpected mutation/collection", c[0].Key)
				return nil, errBackupObservation
			})
			if (err == nil) != (fault == "valid" || fault == "missing" || fault == "count int32" || fault == "count double") {
				t.Fatal("window decision", err)
			}
			if fault == "valid" && (chunks != 2 || backups != 4 || counts != 2 || got.End != clock || got.Chunks != 1) {
				t.Fatal("missing bracket")
			}
			if (fault == "count error" || fault == "count canceled" || fault == "count overflow" || fault == "count malformed") && (counts != 1 || chunks != 0) {
				t.Fatal("failed count retried or continued")
			}
			if fault == "missing" && got.Chunks != 0 {
				t.Fatal("missing became success")
			}
			if (fault == "canceled" || fault == "read error") && chunks != 1 {
				t.Fatal("failed read retried")
			}
		})
	}
}

func TestPITRWindowBulkBoundsDoNotWidenOtherReaders(t *testing.T) {
	id, backup, _ := pitrFixture(t)
	clock := Timestamp{Seconds: uint32(backup.ObservedAt.Unix()), Increment: 2}
	for _, count := range []int{65, maxPITRWindowChunks} {
		chunks := make([]bson.D, count)
		for i := range chunks {
			chunks[i] = windowChunk(id, backup.LastWrite, Timestamp{Seconds: backup.LastWrite.Seconds + 1, Increment: uint32(i + 1)}, 1)
		}
		raw := rawBSON(t, pitrReply(chunks...))
		got, err := parsePITRWindow(raw, id, backup, clock, clock)
		if err != nil || got.Chunks != count || got.Bytes != int64(count) || got.End.Increment != uint32(count) {
			t.Fatal("bulk bound rejected", count, err)
		}
		if _, err = document(raw, "ok cursor $clusterTime operationTime"); err == nil {
			t.Fatal("default parser bounds widened")
		}
	}
}
