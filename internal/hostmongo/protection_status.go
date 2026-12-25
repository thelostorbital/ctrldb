// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ProtectionStatus reports the newest completed logical base backup in the
// configured storage and the furthest indexed PITR chunk end. It is monitoring
// input only: metadata never proves stored bytes, continuity or restorability.
type ProtectionStatus struct {
	Newest      *BackupSnapshot `json:"newest,omitempty"`
	PITREnd     Timestamp       `json:"pitrEnd"`
	ClusterTime Timestamp       `json:"clusterTime"`
	ObservedAt  time.Time       `json:"observedAt"`
}

// ObservePBMProtectionStatus uses hello and two bounded majority reads over the
// fixed private TLS transport. It never fetches storage credentials, invokes
// PBM commands or changes any document.
func ObservePBMProtectionStatus(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration) (status ProtectionStatus, err error) {
	if ctx == nil || ctx.Err() != nil {
		return status, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return status, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return status, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return status, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			status, err = ProtectionStatus{}, errBackupObservation
		}
	}()
	return observePBMProtectionStatus(ctx, id, desired, func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	})
}

func observePBMProtectionStatus(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, command func(context.Context, bson.D) (bson.Raw, error)) (ProtectionStatus, error) {
	fail := func() (ProtectionStatus, error) { return ProtectionStatus{}, errBackupObservation }
	expected, err := expectedPBMStorage(desired)
	if ctx == nil || ctx.Err() != nil || !id.valid() || command == nil || err != nil {
		return fail()
	}
	gcs := expected.Lookup("storage", "gcs").Document()
	bucket, bucketOK := gcs.Lookup("bucket").StringValueOK()
	prefix, prefixOK := gcs.Lookup("prefix").StringValueOK()
	if !bucketOK || !prefixOK || bucket == "" {
		return fail()
	}
	first, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(first, id) != nil {
		return fail()
	}
	before, err := clusterClock(first, walltime.Now())
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	backups, err := command(ctx, newestBackupCommand(bucket, prefix))
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	chunks, err := command(ctx, newestChunkCommand(id))
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	last, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || ctx.Err() != nil || verifyHello(last, id) != nil {
		return fail()
	}
	now := walltime.Now()
	clock, err := clusterClock(last, now)
	if err != nil || before.after(clock) {
		return fail()
	}
	status := ProtectionStatus{ClusterTime: clock, ObservedAt: now}
	want, found, err := newestBackupIdentity(backups)
	if err != nil {
		return fail()
	}
	if found {
		snapshot, err := parseBackupSnapshot(backups, last, id, desired, want, now)
		if err != nil {
			return fail()
		}
		status.Newest = &snapshot
	}
	status.PITREnd, err = parseNewestChunk(chunks, id, clock)
	if err != nil {
		return fail()
	}
	return status, nil
}

// The filter only selects candidates; parseBackupSnapshot still verifies every
// projected field of the single returned document against the configuration.
func newestBackupCommand(bucket, prefix string) bson.D {
	projection := bson.D{}
	for _, key := range strings.Fields("_id name opid type compression status start_ts last_transition_ts first_write_ts last_write_ts size pbm_version mongodb_version fcv error src_backup nss shardRemap sel_users_and_roles store.type store.name store.profile store.gcs.bucket store.gcs.prefix replsets.name replsets.node replsets.status replsets.start_ts replsets.last_transition_ts replsets.first_write_ts replsets.last_write_ts replsets.error replsets.iscs replsets.configshard") {
		projection = append(projection, bson.E{Key: key, Value: 1})
	}
	filter := bson.D{{Key: "status", Value: "done"}, {Key: "type", Value: "logical"}, {Key: "store.type", Value: "gcs"}, {Key: "store.gcs.bucket", Value: bucket}, {Key: "store.gcs.prefix", Value: prefix}}
	return bson.D{{Key: "find", Value: "pbmBackups"}, {Key: "filter", Value: filter}, {Key: "projection", Value: projection}, {Key: "sort", Value: bson.D{{Key: "last_write_ts", Value: -1}, {Key: "_id", Value: -1}}}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(1)}, {Key: "batchSize", Value: int32(1)}, {Key: "singleBatch", Value: true}}
}

func newestChunkCommand(id Identity) bson.D {
	return bson.D{{Key: "find", Value: "pbmPITRChunks"}, {Key: "filter", Value: bson.D{{Key: "rs", Value: id.ReplicaSet}}}, {Key: "sort", Value: bson.D{{Key: "end_ts", Value: -1}, {Key: "_id", Value: -1}}}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(1)}, {Key: "batchSize", Value: int32(1)}, {Key: "singleBatch", Value: true}}
}

// newestBackupIdentity extracts the candidate's own name and operation ID so
// the strict single-backup parser can bind them; it grants no provenance.
func newestBackupIdentity(raw bson.Raw) (BackupIdentity, bool, error) {
	items, err := singleBatch(raw, "admin.pbmBackups")
	if err != nil || len(items) == 0 {
		return BackupIdentity{}, false, err
	}
	doc, ok := items[0].DocumentOK()
	if !ok {
		return BackupIdentity{}, false, errBackupObservation
	}
	name, nameOK := doc.Lookup("name").StringValueOK()
	opid, opidOK := doc.Lookup("opid").StringValueOK()
	want := BackupIdentity{name, opid}
	if !nameOK || !opidOK || !want.valid() {
		return BackupIdentity{}, false, errBackupObservation
	}
	return want, true, nil
}

// parseNewestChunk returns the zero timestamp when nothing is indexed.
func parseNewestChunk(raw bson.Raw, id Identity, clock Timestamp) (Timestamp, error) {
	items, err := singleBatch(raw, "admin.pbmPITRChunks")
	if err != nil || len(items) == 0 {
		return Timestamp{}, err
	}
	fields, err := subdocument(items[0], "_id rs fname compression start_ts end_ts size")
	if err != nil || len(fields) != 7 || !textIs(fields["rs"], id.ReplicaSet) || !textIs(fields["compression"], "s2") {
		return Timestamp{}, errBackupObservation
	}
	oid, ok := fields["_id"].ObjectIDOK()
	start, startOK := timestamp(fields["start_ts"])
	end, endOK := timestamp(fields["end_ts"])
	size, sizeOK := fields["size"].Int64OK()
	if !ok || oid.IsZero() || !startOK || !endOK || !sizeOK || size <= 0 || !end.after(start) || end.after(clock) || !textIs(fields["fname"], pitrChunkFile(id.ReplicaSet, start, end)) {
		return Timestamp{}, errBackupObservation
	}
	return end, nil
}

func singleBatch(raw bson.Raw, namespace string) ([]bson.RawValue, error) {
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return nil, errBackupObservation
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], namespace) {
		return nil, errBackupObservation
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return nil, errBackupObservation
	}
	items, err := batch.Values()
	if err != nil || len(items) > 1 {
		return nil, errBackupObservation
	}
	return items, nil
}
