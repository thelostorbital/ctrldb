// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"strings"
	"time"
)

// BackupProgress is a read-only PBM status report, not completion or stored-data
// proof. "not-observed" is not evidence that a dispatched command had no effect.
// Failed, canceled, missing or stalled work never authorizes retry or cleanup.
type BackupProgress struct {
	Backup     BackupIdentity `json:"backup"`
	MetadataID string         `json:"metadataId"`
	Status     string         `json:"status"`
	Heartbeat  Timestamp      `json:"heartbeat"`
	ObservedAt time.Time      `json:"observedAt"`
}

func ObservePBMBackupProgress(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity) (progress BackupProgress, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() {
		return progress, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return progress, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return progress, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return progress, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			progress, err = BackupProgress{}, errBackupObservation
		}
	}()
	return observePBMBackupProgress(ctx, id, desired, backup, func(c bson.D) (bson.Raw, error) { return pbmCommand(ctx, client.Database("admin"), c) })
}
func observePBMBackupProgress(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(bson.D) (bson.Raw, error)) (BackupProgress, error) {
	fail := func() (BackupProgress, error) { return BackupProgress{}, errBackupObservation }
	if ctx == nil || ctx.Err() != nil || !id.valid() || !backup.valid() || command == nil {
		return fail()
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return fail()
	}
	first, err := command(bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(first, id) != nil {
		return fail()
	}
	before, err := clusterClock(first, walltime.Now())
	if err != nil {
		return fail()
	}
	raw, err := command(backupProgressFindCommand(backup))
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	last, err := command(bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(last, id) != nil || ctx.Err() != nil {
		return fail()
	}
	now := walltime.Now()
	after, err := clusterClock(last, now)
	if err != nil || before.after(after) {
		return fail()
	}
	return parseBackupProgress(raw, id, desired, backup, after, now)
}
func backupProgressFindCommand(backup BackupIdentity) bson.D {
	projection := bson.D{}
	for _, key := range strings.Fields("_id name opid type compression status hb pbm_version mongodb_version fcv store.type store.name store.profile store.gcs.bucket store.gcs.prefix src_backup nss shardRemap sel_users_and_roles") {
		projection = append(projection, bson.E{Key: key, Value: 1})
	}
	return bson.D{{Key: "find", Value: "pbmBackups"}, {Key: "filter", Value: bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "name", Value: backup.Name}}, bson.D{{Key: "opid", Value: backup.OperationID}}}}}}, {Key: "projection", Value: projection}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
}
func parseBackupProgress(raw bson.Raw, id Identity, desired host.PBMStorageConfiguration, want BackupIdentity, clock Timestamp, now time.Time) (BackupProgress, error) {
	fail := func() (BackupProgress, error) { return BackupProgress{}, errBackupObservation }
	expected, err := expectedPBMStorage(desired)
	if err != nil || !id.valid() || !want.valid() || now.IsZero() || clock.Seconds == 0 {
		return fail()
	}
	if backupDispatchReadback(raw, nil, "admin.pbmBackups") {
		return BackupProgress{Backup: want, Status: "not-observed", ObservedAt: now.UTC()}, nil
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmBackups") {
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
	meta, err := subdocument(items[0], "_id name opid type compression status hb pbm_version mongodb_version fcv store")
	if err != nil || len(meta) != 11 || !textIs(meta["name"], want.Name) || !textIs(meta["opid"], want.OperationID) || !textIs(meta["type"], "logical") || !textIs(meta["compression"], "s2") || !textIs(meta["pbm_version"], pbmVersion) || !textIs(meta["mongodb_version"], mongoVersion) || !textIs(meta["fcv"], "8.0") {
		return fail()
	}
	oid, ok := meta["_id"].ObjectIDOK()
	hb, hbOK := timestamp(meta["hb"])
	status, statusOK := meta["status"].StringValueOK()
	if !ok || oid.IsZero() || !hbOK || hb.after(clock) || !statusOK {
		return fail()
	}
	switch status {
	case "starting", "running", "dumpDone":
		if clock.Seconds-hb.Seconds > 30 {
			return fail()
		}
	case "done", "error", "canceled":
	default:
		return fail()
	}
	store, err := subdocument(meta["store"], "type gcs")
	if err != nil || len(store) != 2 || !textIs(store["type"], "gcs") {
		return fail()
	}
	gcs, err := subdocument(store["gcs"], "bucket prefix")
	configured := expected.Lookup("storage", "gcs").Document()
	if err != nil || len(gcs) != 2 || !gcs["bucket"].Equal(configured.Lookup("bucket")) || !gcs["prefix"].Equal(configured.Lookup("prefix")) {
		return fail()
	}
	return BackupProgress{want, oid.Hex(), status, hb, now.UTC()}, nil
}
