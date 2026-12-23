// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const maxPITRWindowChunks = 4096

// PITRWindow is a contiguous indexed range beginning at the original completed
// backup's restore point. It reports the actual end, never an inferred extension
// to now. Index metadata alone does not prove stored bytes or restoration.
type PITRWindow struct {
	Backup      BackupSnapshot `json:"backup"`
	ReplicaSet  string         `json:"replicaSet"`
	Chunks      int            `json:"chunks"`
	Bytes       int64          `json:"bytes"`
	End         Timestamp      `json:"end"`
	IndexSHA256 string         `json:"indexSHA256"`
	ClusterTime Timestamp      `json:"clusterTime"`
	ObservedAt  time.Time      `json:"observedAt"`
}

// ObservePBMPITRWindow uses bounded majority reads on the fixed private MongoDB
// transport. An oversized or changing index is refused, not truncated to a
// falsely healthy window. No vendor cleanup, cursor continuation or mutation.
func ObservePBMPITRWindow(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity) (out PITRWindow, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() {
		return out, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return out, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return out, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return out, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			out, err = PITRWindow{}, errBackupObservation
		}
	}()
	return observePBMPITRWindow(ctx, id, desired, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}

// ObserveCopiedPBMPITRWindow is ObservePBMPITRWindow on an isolated restore
// target, for a backup and oplog chunks that sourceMember wrote and resync
// indexed from the target's own copied storage.
func ObserveCopiedPBMPITRWindow(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity, sourceMember string) (out PITRWindow, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() || !strings.HasSuffix(sourceMember, ":27017") || sourceMember == id.MemberDNS+":27017" {
		return out, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return out, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return out, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return out, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			out, err = PITRWindow{}, errBackupObservation
		}
	}()
	return observePBMPITRWindowFrom(ctx, id, sourceMember, desired, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}

func observePBMPITRWindow(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (PITRWindow, error) {
	return observePBMPITRWindowFrom(ctx, id, id.MemberDNS+":27017", desired, backup, command)
}

func observePBMPITRWindowFrom(ctx context.Context, id Identity, node string, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (PITRWindow, error) {
	result, err := observePBMPITRWindowEndFrom(ctx, id, node, desired, backup, command)
	return result.Window, err
}

func observePBMPITRWindowEndFrom(ctx context.Context, id Identity, node string, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (PITRWindowEnd, error) {
	fail := func() (PITRWindowEnd, error) { return PITRWindowEnd{}, errBackupObservation }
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
	first, err := observePBMBackupFrom(ctx, id, node, desired, backup, checked)
	if err != nil {
		return fail()
	}
	// Freeze the query's upper start bound before either read. New chunks whose
	// start is later than this boundary belong to the next observation.
	upper := clock
	before, err := readPITRWindowCount(ctx, command, id, first.LastWrite, upper)
	if err != nil {
		return fail()
	}
	var rows [2]bson.Raw
	for i := range rows {
		if ctx.Err() != nil {
			return fail()
		}
		rows[i], err = command(ctx, pitrWindowFind(id, first.LastWrite, upper))
		if err != nil {
			return fail()
		}
	}
	after, err := readPITRWindowCount(ctx, command, id, first.LastWrite, upper)
	if err != nil || before != after {
		return fail()
	}
	last, err := observePBMBackupFrom(ctx, id, node, desired, backup, checked)
	if err != nil || ctx.Err() != nil || last.ObservedAt.Before(first.ObservedAt) {
		return fail()
	}
	comparison := last
	comparison.ObservedAt = first.ObservedAt
	if comparison != first {
		return fail()
	}
	a, err := parsePITRWindowEnd(rows[0], id, last, upper, clock)
	b, other := parsePITRWindowEnd(rows[1], id, last, upper, clock)
	if err != nil || other != nil || a != b || a.Window.Chunks != before {
		return fail()
	}
	return b, nil
}
func pitrWindowFind(id Identity, anchor, upper Timestamp) bson.D {
	return bson.D{
		{Key: "find", Value: "pbmPITRChunks"},
		{Key: "filter", Value: pitrWindowFilter(id, anchor, upper)},
		{Key: "allowDiskUse", Value: false},
		{Key: "sort", Value: bson.D{{Key: "start_ts", Value: 1}, {Key: "end_ts", Value: 1}, {Key: "_id", Value: 1}}},
		{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}},
		{Key: "limit", Value: int64(maxPITRWindowChunks + 1)}, {Key: "batchSize", Value: int32(maxPITRWindowChunks + 1)}, {Key: "singleBatch", Value: true},
	}
}

// A singleBatch cursor can close at the BSON byte ceiling before reaching its
// document limit. Count the identical bounded predicate on both sides so a
// truncated batch cannot masquerade as the complete selected index.
func readPITRWindowCount(ctx context.Context, command func(context.Context, bson.D) (bson.Raw, error), id Identity, anchor, upper Timestamp) (int, error) {
	if ctx.Err() != nil {
		return 0, errBackupObservation
	}
	raw, err := command(ctx, bson.D{
		{Key: "count", Value: "pbmPITRChunks"},
		{Key: "query", Value: pitrWindowFilter(id, anchor, upper)},
		{Key: "limit", Value: int64(maxPITRWindowChunks + 1)},
		{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}},
	})
	if err != nil || ctx.Err() != nil {
		return 0, errBackupObservation
	}
	doc, err := document(raw, "ok n $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return 0, errBackupObservation
	}
	n, ok := doc["n"].AsInt64OK()
	if !ok || n < 0 || n > maxPITRWindowChunks || !number(doc["n"], n) {
		return 0, errBackupObservation
	}
	return int(n), nil
}
func pitrWindowFilter(id Identity, anchor, upper Timestamp) bson.D {
	return bson.D{{Key: "rs", Value: id.ReplicaSet}, {Key: "end_ts", Value: bson.D{{Key: "$gt", Value: bson.Timestamp{T: anchor.Seconds, I: anchor.Increment}}}}, {Key: "start_ts", Value: bson.D{{Key: "$lte", Value: bson.Timestamp{T: upper.Seconds, I: upper.Increment}}}}}
}
func parsePITRWindow(raw bson.Raw, id Identity, backup BackupSnapshot, upper, clock Timestamp) (PITRWindow, error) {
	result, err := parsePITRWindowEnd(raw, id, backup, upper, clock)
	return result.Window, err
}

func parsePITRWindowEnd(raw bson.Raw, id Identity, backup BackupSnapshot, upper, clock Timestamp) (PITRWindowEnd, error) {
	fail := func() (PITRWindowEnd, error) { return PITRWindowEnd{}, errBackupObservation }
	if !id.valid() || backup.LastWrite.Seconds == 0 || upper.Seconds == 0 || upper.after(clock) || backup.LastWrite.after(upper) || backup.ObservedAt.IsZero() || len(raw) > 8<<20 {
		return fail()
	}
	doc, err := documentLimits(raw, "ok cursor $clusterTime operationTime", 8<<20, maxPITRWindowChunks+1)
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	cursorRaw, ok := doc["cursor"].DocumentOK()
	if !ok {
		return fail()
	}
	cursor, err := documentLimits(cursorRaw, "id ns firstBatch", 8<<20, maxPITRWindowChunks+1)
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmPITRChunks") {
		return fail()
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := batch.Values()
	if err != nil || len(items) > maxPITRWindowChunks {
		return fail()
	}
	out := PITRWindow{Backup: backup, ReplicaSet: id.ReplicaSet, End: backup.LastWrite, ClusterTime: clock, ObservedAt: backup.ObservedAt}
	var tail PITRWindowChunk
	digest := sha256.New()
	ids, files := map[string]bool{}, map[string]bool{}
	var previous Timestamp
	for _, item := range items {
		fields, err := subdocument(item, "_id rs fname compression start_ts end_ts size")
		if err != nil || len(fields) != 7 || !textIs(fields["rs"], id.ReplicaSet) || !textIs(fields["compression"], "s2") {
			return fail()
		}
		oid, ok := fields["_id"].ObjectIDOK()
		start, startOK := timestamp(fields["start_ts"])
		end, endOK := timestamp(fields["end_ts"])
		size, sizeOK := fields["size"].Int64OK()
		if !ok || oid.IsZero() || !startOK || !endOK || !sizeOK || size <= 0 || size > math.MaxInt64-out.Bytes || start.after(upper) || end.after(clock) || !end.after(start) || !end.after(backup.LastWrite) || previous.after(start) || start.after(out.End) {
			return fail()
		}
		name := pitrChunkFile(id.ReplicaSet, start, end)
		if !textIs(fields["fname"], name) || ids[oid.Hex()] || files[name] {
			return fail()
		}
		// Overlapping PBM slices may cover the same period; keep the furthest end.
		// Never move backward or round away a gap in a BSON timestamp increment.
		if end.after(out.End) {
			out.End = end
		}
		previous = start
		ids[oid.Hex()] = true
		files[name] = true
		data, ok := item.DocumentOK()
		if !ok {
			return fail()
		}
		digest.Write(data)
		if tail.End.Seconds == 0 || end.after(tail.End) {
			sum := sha256.Sum256(data)
			tail = PITRWindowChunk{oid.Hex(), hex.EncodeToString(sum[:]), name, start, end, size}
		}
		out.Chunks++
		out.Bytes += size
	}
	out.IndexSHA256 = hex.EncodeToString(digest.Sum(nil))
	return PITRWindowEnd{out, tail}, nil
}

// MatchesBackup checks report shape and its original completed-backup binding.
// The digest describes observed index bytes, not verified backup objects.
func (w PITRWindow) MatchesBackup(original BackupSnapshot, replica string, now time.Time) bool {
	if !replicaName.MatchString(replica) || w.ReplicaSet != replica || now.IsZero() || w.ObservedAt.IsZero() || w.ObservedAt.Location() != time.UTC || w.ObservedAt.After(now) || now.Sub(w.ObservedAt) > 30*time.Second || w.Backup.ObservedAt != w.ObservedAt || !w.ObservedAt.After(original.ObservedAt) {
		return false
	}
	comparison := w.Backup
	comparison.ObservedAt = original.ObservedAt
	digest, err := hex.DecodeString(w.IndexSHA256)
	if comparison != original || err != nil || len(digest) != 32 || hex.EncodeToString(digest) != w.IndexSHA256 || w.Chunks < 0 || w.Chunks > maxPITRWindowChunks || w.ClusterTime.Seconds == 0 || int64(w.ClusterTime.Seconds) < w.ObservedAt.Unix()-30 || int64(w.ClusterTime.Seconds) > w.ObservedAt.Unix()+30 || w.End.after(w.ClusterTime) {
		return false
	}
	if w.Chunks == 0 {
		empty := sha256.Sum256(nil)
		return w.Bytes == 0 && w.End == original.LastWrite && w.IndexSHA256 == hex.EncodeToString(empty[:])
	}
	return w.Bytes >= int64(w.Chunks) && w.End.after(original.LastWrite)
}
