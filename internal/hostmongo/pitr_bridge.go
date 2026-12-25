// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// PITRBridge reports indexed metadata for the first finalized chunk covering the
// original backup restore point. It does not prove object integrity, a complete
// recovery window, DR replication or a successful restore. Found=false is pending.
type PITRBridge struct {
	Backup         BackupSnapshot `json:"backup"`
	Found          bool           `json:"found"`
	MetadataID     string         `json:"metadataId"`
	MetadataSHA256 string         `json:"metadataSHA256"`
	File           string         `json:"file"`
	Start          Timestamp      `json:"start"`
	End            Timestamp      `json:"end"`
	Size           int64          `json:"size"`
	ObservedAt     time.Time      `json:"observedAt"`
}

// ObservePBMPITRBridge never changes PITR configuration, starts a backup, retries
// a command, or invokes vendor cleanup. Original dispatch custody is required by
// the InitializedHost wrapper; the caller cannot supply its own restore point.
func ObservePBMPITRBridge(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity) (result PITRBridge, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() {
		return result, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return result, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return result, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			result, err = PITRBridge{}, errBackupObservation
		}
	}()
	return observePBMPITRBridge(ctx, id, desired, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}

func observePBMPITRBridge(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (PITRBridge, error) {
	fail := func() (PITRBridge, error) { return PITRBridge{}, errBackupObservation }
	if command == nil {
		return fail()
	}
	var clock Timestamp
	checked := func(ctx context.Context, c bson.D) (bson.Raw, error) {
		raw, err := command(ctx, c)
		if err == nil && c[0].Key == "hello" {
			next, e := clusterClock(raw, walltime.Now())
			if e != nil || clock.after(next) {
				return nil, errBackupObservation
			}
			clock = next
		}
		return raw, err
	}
	first, err := observePBMBackup(ctx, id, desired, backup, checked)
	if err != nil {
		return fail()
	}
	var rows [2]bson.Raw
	for i := range rows {
		if ctx.Err() != nil {
			return fail()
		}
		rows[i], err = command(ctx, pitrBridgeFind(id, first.LastWrite))
		if err != nil {
			return fail()
		}
	}
	last, err := observePBMBackup(ctx, id, desired, backup, checked)
	if err != nil || ctx.Err() != nil || last.ObservedAt.Before(first.ObservedAt) {
		return fail()
	}
	comparison := last
	comparison.ObservedAt = first.ObservedAt
	if comparison != first {
		return fail()
	}
	a, err := parsePITRBridge(rows[0], id, last, clock)
	b, other := parsePITRBridge(rows[1], id, last, clock)
	if err != nil || other != nil || a != b {
		return fail()
	}
	return b, nil
}
func pitrBridgeFind(id Identity, anchor Timestamp) bson.D {
	point := bson.Timestamp{T: anchor.Seconds, I: anchor.Increment}
	return bson.D{
		{Key: "find", Value: "pbmPITRChunks"},
		{Key: "filter", Value: bson.D{{Key: "rs", Value: id.ReplicaSet}, {Key: "start_ts", Value: bson.D{{Key: "$lte", Value: point}}}, {Key: "end_ts", Value: bson.D{{Key: "$gt", Value: point}}}}},
		{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}},
		{Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true},
	}
}
func parsePITRBridge(raw bson.Raw, id Identity, backup BackupSnapshot, clock Timestamp) (PITRBridge, error) {
	fail := func() (PITRBridge, error) { return PITRBridge{}, errBackupObservation }
	if !id.valid() || backup.LastWrite.Seconds == 0 || backup.ObservedAt.IsZero() || clock.Seconds == 0 {
		return fail()
	}
	out := PITRBridge{Backup: backup, ObservedAt: backup.ObservedAt}
	if backupDispatchReadback(raw, nil, "admin.pbmPITRChunks") {
		return out, nil
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmPITRChunks") {
		return fail()
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := batch.Values()
	if err != nil || len(items) != 1 {
		return fail()
	}
	chunk, err := subdocument(items[0], "_id rs fname compression start_ts end_ts size")
	if err != nil || len(chunk) != 7 || !textIs(chunk["rs"], id.ReplicaSet) || !textIs(chunk["compression"], "s2") {
		return fail()
	}
	oid, ok := chunk["_id"].ObjectIDOK()
	start, startOK := timestamp(chunk["start_ts"])
	end, endOK := timestamp(chunk["end_ts"])
	size, sizeOK := chunk["size"].Int64OK()
	// Compare full BSON timestamps, including increments: one missing increment
	// at the restore boundary must never be rounded into continuity.
	if !ok || oid.IsZero() || !startOK || !endOK || start.after(backup.LastWrite) || !end.after(backup.LastWrite) || !end.after(start) || !sizeOK || size <= 0 || end.after(clock) {
		return fail()
	}
	name := pitrChunkFile(id.ReplicaSet, start, end)
	if !textIs(chunk["fname"], name) {
		return fail()
	}
	data, ok := items[0].DocumentOK()
	if !ok {
		return fail()
	}
	sum := sha256.Sum256(data)
	out.Found, out.MetadataID, out.MetadataSHA256, out.File, out.Start, out.End, out.Size = true, oid.Hex(), hex.EncodeToString(sum[:]), name, start, end, size
	return out, nil
}
func pitrChunkFile(rs string, start, end Timestamp) string {
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	return fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", rs, first.Format("20060102"), first.Format("20060102150405"), start.Increment, last.Format("20060102150405"), end.Increment)
}

// MatchesBackup validates a reported bridge against a previously recorded
// completion and independently configured replica. It verifies metadata shape
// only; callers must authenticate, order and persist the report separately.
func (b PITRBridge) MatchesBackup(original BackupSnapshot, replica string, now time.Time) bool {
	if !replicaName.MatchString(replica) || now.IsZero() || b.ObservedAt.IsZero() || b.ObservedAt.Location() != time.UTC || b.ObservedAt.After(now) || now.Sub(b.ObservedAt) > 30*time.Second || b.Backup.ObservedAt != b.ObservedAt || !b.ObservedAt.After(original.ObservedAt) {
		return false
	}
	comparison := b.Backup
	comparison.ObservedAt = original.ObservedAt
	if comparison != original {
		return false
	}
	if !b.Found {
		return b.MetadataID == "" && b.MetadataSHA256 == "" && b.File == "" && b.Start == (Timestamp{}) && b.End == (Timestamp{}) && b.Size == 0
	}
	oid, err := bson.ObjectIDFromHex(b.MetadataID)
	digest, digestErr := hex.DecodeString(b.MetadataSHA256)
	return err == nil && !oid.IsZero() && oid.Hex() == b.MetadataID && digestErr == nil && len(digest) == 32 && hex.EncodeToString(digest) == b.MetadataSHA256 && b.Start.Seconds > 0 && !b.Start.after(original.LastWrite) && b.End.after(original.LastWrite) && b.End.after(b.Start) && int64(b.End.Seconds) <= b.ObservedAt.Unix()+30 && b.Size > 0 && b.File == pitrChunkFile(replica, b.Start, b.End)
}
