// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// CheckBackupAvailability refuses existing operation locks except the exact
// current single-member PITR worker. It never removes stale locks. This read
// must be combined with exclusive operation ownership; it is not lock acquisition.
func CheckBackupAvailability(ctx context.Context, id Identity, ca []byte, password host.Secret, epoch Timestamp) (err error) {
	if ctx == nil || ctx.Err() != nil || epoch.Seconds == 0 {
		return errBackupDispatch
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return errBackupDispatch
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return errBackupDispatch
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			err = errBackupDispatch
		}
	}()
	return checkBackupAvailability(ctx, id, epoch, func(c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}

func checkBackupAvailability(ctx context.Context, id Identity, epoch Timestamp, command func(bson.D) (bson.Raw, error)) error {
	if ctx == nil || ctx.Err() != nil || !id.valid() || epoch.Seconds == 0 || command == nil {
		return errBackupDispatch
	}
	hello, err := command(bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return errBackupDispatch
	}
	before, err := clusterClock(hello, walltime.Now())
	if err != nil || epoch.after(before) {
		return errBackupDispatch
	}
	collections := []string{"pbmLock", "pbmLockOp"}
	observations := make([]bson.Raw, 0, len(collections))
	for _, collection := range collections {
		found, err := command(bson.D{{Key: "find", Value: collection}, {Key: "filter", Value: bson.D{}}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}})
		if err != nil {
			return errBackupDispatch
		}
		observations = append(observations, found)
	}
	hello, err = command(bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil || ctx.Err() != nil {
		return errBackupDispatch
	}
	after, err := clusterClock(hello, walltime.Now())
	if err != nil || before.after(after) {
		return errBackupDispatch
	}
	// A PITR heartbeat may advance during the reads. Compare it with the
	// final server clock, while still refusing stale or future observations.
	for i, found := range observations {
		if !backupLocksAvailable(found, collections[i], id, epoch, after) {
			return errBackupDispatch
		}
	}
	return nil
}
func backupLocksAvailable(raw bson.Raw, collection string, id Identity, epoch, clock Timestamp) bool {
	if (collection != "pbmLock" && collection != "pbmLockOp") || !id.valid() || epoch.Seconds == 0 || epoch.after(clock) {
		return false
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return false
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin."+collection) {
		return false
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return false
	}
	items, err := batch.Values()
	if err != nil {
		return false
	}
	if len(items) == 0 {
		return true
	}
	if collection != "pbmLockOp" || len(items) != 1 {
		return false
	}
	lock, err := subdocument(items[0], "_id type replset node epoch hb")
	if err != nil || len(lock) != 6 || !textIs(lock["type"], "pitr") || !textIs(lock["replset"], id.ReplicaSet) || !textIs(lock["node"], id.MemberDNS+":27017") {
		return false
	}
	oid, ok := lock["_id"].ObjectIDOK()
	observed, epochOK := timestamp(lock["epoch"])
	hb, hbOK := timestamp(lock["hb"])
	return ok && !oid.IsZero() && epochOK && observed == epoch && hbOK && !hb.after(clock) && clock.Seconds-hb.Seconds <= 30
}
