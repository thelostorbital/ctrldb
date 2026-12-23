// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errRestoreDispatch = errors.New("PBM resync or restore dispatch refused or uncertain; preserve original intent")

// copiedBackupName is the only backup name a rehearsal restores: the names
// CtrlDB's own backup dispatch creates (ctrldb-<command ObjectID>).
var copiedBackupName = regexp.MustCompile(`^ctrldb-[0-9a-f]{24}$`)

// RestoreCommandIntent identifies one fixed PBM resync or logical restore
// command. OplogSeconds is zero for a base restore and the exclusive
// point-in-time second for PITR; it is always zero for resync.
type RestoreCommandIntent struct {
	Kind           string `json:"kind"`
	CommandID      string `json:"commandId"`
	Name           string `json:"name,omitempty"`
	BackupName     string `json:"backupName,omitempty"`
	OplogSeconds   uint32 `json:"oplogSeconds,omitempty"`
	DocumentSHA256 string `json:"documentSHA256"`
	Timestamp      int64  `json:"timestamp"`
}

// RestoreDispatchReceipt follows the backup receipt semantics: Dispatched
// preserves a possibly applied command; nothing in it authorizes a retry.
type RestoreDispatchReceipt struct {
	Intent           RestoreCommandIntent `json:"intent"`
	Dispatched       bool                 `json:"dispatched"`
	Acknowledged     bool                 `json:"acknowledged"`
	ReadbackVerified bool                 `json:"readbackVerified"`
}

// RestoreDispatchAuthority belongs to the original restore operation. Before
// consumes the single attempt and durably records intent; Revalidate rechecks
// the operation immediately before and after dispatch; Record preserves the
// receipt even after cancellation.
type RestoreDispatchAuthority interface {
	BeforeRestoreCommand(context.Context, RestoreCommandIntent) error
	RevalidateRestoreCommand(context.Context, RestoreCommandIntent) error
	RecordRestoreCommand(context.Context, RestoreDispatchReceipt) error
}

// RestoreRequest selects one command. Kind "resync" rebuilds the catalogue
// from the configured storage; "restore" restores BackupName, and with a
// nonzero OplogSeconds replays the copied oplog up to that second.
type RestoreRequest struct {
	Kind         string
	BackupName   string
	OplogSeconds uint32
}

func (r RestoreRequest) valid() bool {
	switch r.Kind {
	case "resync":
		return r.BackupName == "" && r.OplogSeconds == 0
	case "restore":
		return copiedBackupName.MatchString(r.BackupName)
	}
	return false
}

// RestoreCommandDocument renders the exact command. Its timestamp and
// ObjectID come from the dispatcher; callers verify reports by re-rendering.
func RestoreCommandDocument(oid bson.ObjectID, at int64, r RestoreRequest) (bson.Raw, string, error) {
	if oid.IsZero() || at <= 0 || !r.valid() {
		return nil, "", errRestoreDispatch
	}
	doc := bson.D{{Key: "_id", Value: oid}, {Key: "cmd", Value: r.Kind}}
	name := ""
	if r.Kind == "resync" {
		doc = append(doc, bson.E{Key: "resync", Value: bson.D{}})
	} else {
		name = "ctrldb-rst-" + oid.Hex()
		restore := bson.D{{Key: "name", Value: name}, {Key: "backupName", Value: r.BackupName}}
		if r.OplogSeconds != 0 {
			restore = append(restore, bson.E{Key: "oplogTS", Value: bson.Timestamp{T: r.OplogSeconds}})
		}
		doc = append(doc, bson.E{Key: "restore", Value: restore})
	}
	doc = append(doc, bson.E{Key: "ts", Value: at})
	raw, err := bson.Marshal(doc)
	if err != nil {
		return nil, "", errRestoreDispatch
	}
	return raw, name, nil
}

// VerifyRestoreCommandIntent reconstructs the command bytes from the intent.
func VerifyRestoreCommandIntent(i RestoreCommandIntent) error {
	oid, err := bson.ObjectIDFromHex(i.CommandID)
	if err != nil || oid.Hex() != i.CommandID {
		return errRestoreDispatch
	}
	raw, name, err := RestoreCommandDocument(oid, i.Timestamp, RestoreRequest{Kind: i.Kind, BackupName: i.BackupName, OplogSeconds: i.OplogSeconds})
	sum := sha256.Sum256(raw)
	if err != nil || name != i.Name || hex.EncodeToString(sum[:]) != i.DocumentSHA256 {
		return errRestoreDispatch
	}
	return nil
}

// DispatchPBMRestoreCommand inserts one fixed resync or restore command
// through the fixed loopback TLS connection. It never retries, cancels or
// cleans up PBM work.
func DispatchPBMRestoreCommand(ctx context.Context, id Identity, ca []byte, password host.Secret, r RestoreRequest, authority RestoreDispatchAuthority) (receipt RestoreDispatchReceipt, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil {
		return receipt, errRestoreDispatch
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return receipt, errRestoreDispatch
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return receipt, errRestoreDispatch
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			err = errRestoreDispatch
		}
	}()
	return dispatchPBMRestoreCommand(ctx, id, r, authority, func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	}, walltime.Now)
}

func dispatchPBMRestoreCommand(ctx context.Context, id Identity, r RestoreRequest, authority RestoreDispatchAuthority, command func(context.Context, bson.D) (bson.Raw, error), clock func() time.Time) (receipt RestoreDispatchReceipt, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || command == nil || clock == nil || !id.valid() || !r.valid() {
		return receipt, errRestoreDispatch
	}
	hello, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return receipt, errRestoreDispatch
	}
	if _, err := clusterClock(hello, clock().UTC()); err != nil {
		return receipt, errRestoreDispatch
	}
	oid := bson.NewObjectID()
	at := clock().UTC().Unix()
	raw, name, err := RestoreCommandDocument(oid, at, r)
	if err != nil {
		return receipt, errRestoreDispatch
	}
	sum := sha256.Sum256(raw)
	intent := RestoreCommandIntent{Kind: r.Kind, CommandID: oid.Hex(), Name: name, BackupName: r.BackupName, OplogSeconds: r.OplogSeconds, DocumentSHA256: hex.EncodeToString(sum[:]), Timestamp: at}
	if authority.BeforeRestoreCommand(ctx, intent) != nil || ctx.Err() != nil {
		return receipt, errRestoreDispatch
	}
	receipt.Intent = intent
	// PBM deduplicates commands by cmd+ts in whole seconds; any command for
	// this second or later, or this exact ID, prevents dispatch.
	filter := bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "_id", Value: oid}}, bson.D{{Key: "ts", Value: bson.D{{Key: "$gte", Value: at}}}}}}}
	found, err := command(ctx, backupCommandFind(filter))
	if err != nil || !backupCommandReadback(found, nil) {
		return receipt, errRestoreDispatch
	}
	if authority.RevalidateRestoreCommand(ctx, intent) != nil || ctx.Err() != nil || clock().UTC().Unix() < at || clock().UTC().Unix()-at > 30 {
		return receipt, errRestoreDispatch
	}
	receipt.Dispatched = true
	defer func() {
		recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if authority.RecordRestoreCommand(recordCtx, receipt) != nil {
			err = errRestoreDispatch
		}
	}()
	reply, err := command(ctx, backupInsertCommand(raw))
	if err != nil || !acknowledgedPBMInsert(reply) {
		return receipt, errRestoreDispatch
	}
	receipt.Acknowledged = true
	if ctx.Err() != nil || authority.RevalidateRestoreCommand(ctx, intent) != nil {
		return receipt, errRestoreDispatch
	}
	found, err = command(ctx, backupCommandFind(bson.D{{Key: "_id", Value: oid}}))
	if err != nil || !backupCommandReadback(found, raw) {
		return receipt, errRestoreDispatch
	}
	receipt.ReadbackVerified = true
	return receipt, nil
}
