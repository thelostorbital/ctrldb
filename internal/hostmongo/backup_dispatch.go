// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errBackupDispatch = errors.New("PBM backup dispatch refused or uncertain; preserve original intent")

type BackupCommandIntent struct {
	Backup              BackupIdentity `json:"backup"`
	DocumentSHA256      string         `json:"documentSHA256"`
	ConfigurationSHA256 string         `json:"configurationSHA256"`
	Timestamp           int64          `json:"timestamp"`
}

// A receipt with Dispatched set preserves an uncertain effect even if the
// server never acknowledges it. Neither acknowledgement nor readback proves
// that the agent ran or completed a backup. No field authorizes a retry.
type BackupDispatchReceipt struct {
	Intent           BackupCommandIntent `json:"intent"`
	Dispatched       bool                `json:"dispatched"`
	Acknowledged     bool                `json:"acknowledged"`
	ReadbackVerified bool                `json:"readbackVerified"`
}

// BackupDispatchAuthority must belong to the original continuous operation.
// Before consumes a single attempt and durably records intent, current storage
// protection/deletion denial, budget, process identity and absence of conflicting
// work. Revalidate checks these conditions immediately before dispatch and
// afterward. Record preserves partial outcomes even after cancellation. No
// production caller may substitute a saved hash or manifest for this authority.
type BackupDispatchAuthority interface {
	BeforeBackupCommand(context.Context, BackupCommandIntent) error
	RevalidateBackupCommand(context.Context, BackupCommandIntent) error
	RecordBackupCommand(context.Context, BackupDispatchReceipt) error
}

// PBMBackupDispatchWindow bounds one backup dispatch, including the authority
// checks it calls: one before the command, one immediately before the insert
// and two after it, plus an availability probe in each of the first two. On
// live attempt 120 (11 Dec 2026) each full check took about 8.5 seconds, so
// the dispatch needed about 40 seconds and a 30-second window expired in its
// last check after the command was inserted, acknowledged and read back.
const PBMBackupDispatchWindow = 60 * time.Second

// DispatchPBMBackup inserts one fixed full logical-backup command. It never
// calls vendor retry, cancellation, resync or cleanup APIs. Caller must retain
// host/control ownership through independent completion and storage verification.
func DispatchPBMBackup(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, authority BackupDispatchAuthority) (receipt BackupDispatchReceipt, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil {
		return receipt, errBackupDispatch
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return receipt, errBackupDispatch
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return receipt, errBackupDispatch
	}
	ctx, cancel := context.WithTimeout(ctx, PBMBackupDispatchWindow)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return receipt, errBackupDispatch
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			err = errBackupDispatch
		}
	}()
	return dispatchPBMBackup(ctx, id, desired, authority, func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	})
}
func dispatchPBMBackup(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, authority BackupDispatchAuthority, command func(context.Context, bson.D) (bson.Raw, error)) (receipt BackupDispatchReceipt, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || command == nil || !id.valid() {
		return receipt, errBackupDispatch
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return receipt, errBackupDispatch
	}
	hello, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return receipt, errBackupDispatch
	}
	if _, err := clusterClock(hello, walltime.Now()); err != nil {
		return receipt, errBackupDispatch
	}
	oid := bson.NewObjectID()
	at := walltime.Now().Unix()
	backup := BackupIdentity{Name: "ctrldb-" + oid.Hex(), OperationID: oid.Hex()}
	raw, err := backupCommandDocument(oid, at)
	if err != nil {
		return receipt, errBackupDispatch
	}
	sum := sha256.Sum256(raw)
	intent := BackupCommandIntent{backup, hex.EncodeToString(sum[:]), desired.SHA256(), at}
	if authority.BeforeBackupCommand(ctx, intent) != nil || ctx.Err() != nil {
		return receipt, errBackupDispatch
	}
	receipt.Intent = intent
	// PBM's receiver deduplicates by cmd+ts (whole seconds), not _id. A command
	// for this second or a future second prevents dispatch; never advance its
	// timestamp or retry to work around a conflict under the same admission.
	filter := bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "_id", Value: oid}}, bson.D{{Key: "backup.name", Value: backup.Name}}, bson.D{{Key: "cmd", Value: "backup"}, {Key: "ts", Value: bson.D{{Key: "$gte", Value: at}}}}}}}
	found, err := command(ctx, backupCommandFind(filter))
	if err != nil || !backupCommandReadback(found, nil) {
		return receipt, errBackupDispatch
	}
	found, err = command(ctx, backupFindCommand(backup))
	if err != nil || !backupDispatchReadback(found, nil, "admin.pbmBackups") {
		return receipt, errBackupDispatch
	}
	if authority.RevalidateBackupCommand(ctx, intent) != nil || ctx.Err() != nil || walltime.Now().Unix() < at || walltime.Now().Unix()-at > 30 {
		return receipt, errBackupDispatch
	}
	receipt.Dispatched = true
	// Once a request may have reached MongoDB, always retain its exact identity.
	// Record failure remains terminal; it does not undo provider effects.
	defer func() {
		recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if authority.RecordBackupCommand(recordCtx, receipt) != nil {
			err = errBackupDispatch
		}
	}()
	reply, err := command(ctx, backupInsertCommand(raw))
	if err != nil || !acknowledgedPBMInsert(reply) {
		return receipt, errBackupDispatch
	}
	receipt.Acknowledged = true
	if ctx.Err() != nil || authority.RevalidateBackupCommand(ctx, intent) != nil {
		return receipt, errBackupDispatch
	}
	found, err = command(ctx, backupCommandFind(bson.D{{Key: "_id", Value: oid}}))
	if err != nil || !backupCommandReadback(found, raw) {
		return receipt, errBackupDispatch
	}
	receipt.ReadbackVerified = true
	if ctx.Err() != nil || authority.RevalidateBackupCommand(ctx, intent) != nil {
		return receipt, errBackupDispatch
	}
	return receipt, nil
}
func backupCommandFind(filter bson.D) bson.D {
	return bson.D{{Key: "find", Value: "pbmCmd"}, {Key: "filter", Value: filter}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
}
func backupCommandReadback(raw, expected bson.Raw) bool {
	return backupDispatchReadback(raw, expected, "admin.pbmCmd")
}
func backupDispatchReadback(raw, expected bson.Raw, namespace string) bool {
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return false
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], namespace) {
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
	if expected == nil {
		return len(items) == 0
	}
	if len(items) != 1 {
		return false
	}
	actual, ok := items[0].DocumentOK()
	return ok && samePBMDocument(actual, expected)
}

func backupCommandDocument(oid bson.ObjectID, at int64) (bson.Raw, error) {
	backup := BackupIdentity{Name: "ctrldb-" + oid.Hex(), OperationID: oid.Hex()}
	return bson.Marshal(bson.D{{Key: "_id", Value: oid}, {Key: "cmd", Value: "backup"}, {Key: "backup", Value: bson.D{{Key: "type", Value: "logical"}, {Key: "base", Value: false}, {Key: "name", Value: backup.Name}, {Key: "compression", Value: "s2"}, {Key: "numParallelColls", Value: int32(1)}}}, {Key: "ts", Value: at}})
}

func backupInsertCommand(raw bson.Raw) bson.D {
	return bson.D{{Key: "insert", Value: "pbmCmd"}, {Key: "documents", Value: bson.A{bson.Raw(raw)}}, {Key: "ordered", Value: true}, {Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
}

// VerifyBackupCommandIntent reconstructs the fixed command bytes from its
// original identity. This validates a report, not provider execution.
func VerifyBackupCommandIntent(i BackupCommandIntent, desired host.PBMStorageConfiguration) error {
	if _, err := expectedPBMStorage(desired); err != nil {
		return errBackupDispatch
	}
	oid, err := bson.ObjectIDFromHex(i.Backup.OperationID)
	if err != nil || oid.IsZero() || oid.Hex() != i.Backup.OperationID || i.Backup.Name != "ctrldb-"+oid.Hex() || i.Timestamp <= 0 || i.ConfigurationSHA256 != desired.SHA256() {
		return errBackupDispatch
	}
	raw, err := backupCommandDocument(oid, i.Timestamp)
	if err != nil {
		return errBackupDispatch
	}
	sum := sha256.Sum256(raw)
	if i.DocumentSHA256 != hex.EncodeToString(sum[:]) {
		return errBackupDispatch
	}
	return nil
}
