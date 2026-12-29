// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestPITRWindowEndSelectsExactFurthestChunkFromSameIndex(t *testing.T) {
	id, backup, _ := pitrFixture(t)
	original := backup
	original.ObservedAt = backup.ObservedAt.Add(-time.Second)
	middle := Timestamp{Seconds: backup.LastWrite.Seconds + 4, Increment: 1}
	clock := Timestamp{Seconds: uint32(backup.ObservedAt.Unix()), Increment: 2}
	for _, mode := range []string{"two", "overlap", "equal-end", "empty"} {
		t.Run(mode, func(t *testing.T) {
			chunks := []bson.D{windowChunk(id, backup.LastWrite, middle, 128), windowChunk(id, middle, clock, 256)}
			selected := 1
			switch mode {
			case "overlap":
				chunks[1] = windowChunk(id, Timestamp{Seconds: middle.Seconds - 1}, clock, 256)
			case "equal-end":
				chunks[0] = windowChunk(id, backup.LastWrite, clock, 128)
				selected = 0
			case "empty":
				chunks = nil
			}
			raw := rawBSON(t, pitrReply(chunks...))
			got, err := parsePITRWindowEnd(raw, id, backup, clock, clock)
			legacy, legacyErr := parsePITRWindow(raw, id, backup, clock, clock)
			if err != nil || legacyErr != nil || got.Window != legacy {
				t.Fatal("changed window semantics", err, legacyErr)
			}
			if mode == "empty" {
				if got.Chunk != (PITRWindowChunk{}) || got.MatchesBackup(original, id.ReplicaSet, backup.ObservedAt) {
					t.Fatal("empty window acquired chunk proof")
				}
				return
			}
			doc := rawBSON(t, chunks[selected])
			sum := sha256.Sum256(doc)
			if !got.MatchesBackup(original, id.ReplicaSet, backup.ObservedAt) || got.Chunk.End != legacy.End || got.Chunk.MetadataID != doc.Lookup("_id").ObjectID().Hex() || got.Chunk.MetadataSHA256 != hex.EncodeToString(sum[:]) || got.Chunk.Size != doc.Lookup("size").Int64() {
				t.Fatal("wrong selected chunk", got)
			}
			for _, fault := range []string{"id", "hash", "file", "end", "size", "foreign", "old"} {
				bad := got
				switch fault {
				case "id":
					bad.Chunk.MetadataID = strings.Repeat("0", 24)
				case "hash":
					bad.Chunk.MetadataSHA256 = "bad"
				case "file":
					bad.Chunk.File = "../other"
				case "end":
					bad.Chunk.End.Increment++
				case "size":
					bad.Chunk.Size = bad.Window.Bytes + 1
				case "foreign":
					bad.Window.Backup.MetadataSHA256 = "foreign"
				case "old":
					bad.Window.ObservedAt = backup.ObservedAt.Add(-time.Minute)
				}
				if bad.MatchesBackup(original, id.ReplicaSet, backup.ObservedAt) || bad.SHA256() == got.SHA256() {
					t.Fatal("unbound chunk accepted", fault)
				}
			}
		})
	}
}

func TestPITRWindowEndNativeReadRejectsReplacement(t *testing.T) {
	for _, replace := range []bool{false, true} {
		desired, want, doc, hello, id, _ := backupFixture(t)
		anchor, _ := timestamp(rawBSON(t, doc).Lookup("last_write_ts"))
		clock, _ := timestamp(rawBSON(t, hello).Lookup("$clusterTime", "clusterTime"))
		chunk := windowChunk(id, anchor, clock, 128)
		chunks, backups, counts := 0, 0, 0
		result, err := observePBMPITRWindowEndFrom(context.Background(), id, id.MemberDNS+":27017", desired, want, func(_ context.Context, c bson.D) (bson.Raw, error) {
			switch c[0].Key {
			case "hello":
				return rawBSON(t, hello), nil
			case "count":
				counts++
				return rawBSON(t, bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int64(1)}}), nil
			case "find":
				switch c[0].Value {
				case "pbmBackups":
					backups++
					return rawBSON(t, backupReply(doc)), nil
				case "pbmPITRChunks":
					chunks++
					value := chunk
					if replace && chunks == 2 {
						value = setField(value, "_id", bson.NewObjectID())
					}
					return rawBSON(t, pitrReply(value)), nil
				}
			}
			t.Fatal("unexpected mutation/collection", c[0].Key)
			return nil, errBackupObservation
		})
		if (err == nil) == replace {
			t.Fatal("replacement decision", err)
		}
		if !replace && (chunks != 2 || counts != 2 || backups != 4 || result.Chunk.End != result.Window.End || result.Chunk.Size != 128) {
			t.Fatal("lost native bracket")
		}
		if replace && result != (PITRWindowEnd{}) {
			t.Fatal("failed read returned proof")
		}
	}
}
