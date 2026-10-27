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
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// storageFailure carries only a fixed stage, never database output.
type storageFailure string

func (e storageFailure) Error() string { return errStorageObservation.Error() }
func (e storageFailure) Unwrap() error { return errStorageObservation }

// PBMStorageFailureStage returns a bounded public diagnostic for a native failure.
func PBMStorageFailureStage(err error) string {
	var failure storageFailure
	if errors.As(err, &failure) && ValidPBMStorageFailureStage(string(failure)) {
		return string(failure)
	}
	return "database-operation"
}

// ValidPBMStorageFailureStage rejects arbitrary error text in public receipts.
func ValidPBMStorageFailureStage(stage string) bool {
	switch stage {
	case "database-operation", "database-input", "database-connect", "database-disconnect", "database-hello", "database-clock", "database-document", "database-admission", "database-indexes-before", "database-empty", "database-revalidate-before", "database-insert", "database-revalidate-after", "database-indexes-after", "database-readback", "database-clock-after", "database-verify", "database-record":
		return true
	}
	return false
}

// PBMStorageWriteIntent binds the prospective insert to its exact bytes. It is
// not a provider receipt; only a verified successful insert may produce one.
type PBMStorageWriteIntent struct {
	ConfigID            string    `json:"configId"`
	DocumentSHA256      string    `json:"documentSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	ManifestSHA256      string    `json:"manifestSHA256"`
	Epoch               Timestamp `json:"epoch"`
}

// PBMStorageAuthority belongs to the continuous operation owner. Before must
// consume a single-use admission, verify current storage protection and process
// custody, and persist the intent before returning. Revalidate must check those
// same prerequisites and the durable intent. Record must persist the original
// acknowledgement/readback under that claim. An error never authorizes retry,
// compensation, claim release, or inference of ownership from matching state.
type PBMStorageAuthority interface {
	BeforePBMStorageInsert(context.Context, PBMStorageWriteIntent) error
	RevalidatePBMStorageInsert(context.Context, PBMStorageWriteIntent) error
	RecordPBMStorageInsert(context.Context, PBMStorageWriteIntent, PBMStorageSnapshot) error
}

// CreatePBMStorage inserts into an empty, uniquely indexed configuration
// collection. It never replaces existing configuration. This boundary requires
// an operation authority; rendering desired configuration alone cannot write.
func CreatePBMStorage(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, authority PBMStorageAuthority) (snapshot PBMStorageSnapshot, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil {
		return snapshot, storageFailure("database-input")
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return snapshot, storageFailure("database-input")
	}
	opts, err := clientOptions(id, ca, password, time.Now().UTC())
	if err != nil {
		return snapshot, storageFailure("database-input")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return snapshot, storageFailure("database-connect")
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = PBMStorageSnapshot{}, storageFailure("database-disconnect")
		}
	}()
	command := func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	}
	return createPBMStorage(ctx, id, desired, authority, command)
}

func createPBMStorage(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, authority PBMStorageAuthority, command func(context.Context, bson.D) (bson.Raw, error)) (PBMStorageSnapshot, error) {
	fail := func(stage string) (PBMStorageSnapshot, error) { return PBMStorageSnapshot{}, storageFailure(stage) }
	hello, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return fail("database-hello")
	}
	epoch, err := clusterClock(hello, time.Now().UTC())
	if err != nil {
		return fail("database-clock")
	}
	body, err := expectedPBMStorage(desired)
	if err != nil {
		return fail("database-document")
	}
	oid := bson.NewObjectID()
	doc := bson.D{{Key: "_id", Value: oid}}
	for _, name := range []string{"storage", "pitr", "backup"} {
		doc = append(doc, bson.E{Key: name, Value: body.Lookup(name).Document()})
	}
	doc = append(doc, bson.E{Key: "epoch", Value: bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}})
	raw, err := bson.Marshal(doc)
	if err != nil {
		return fail("database-document")
	}
	hash := sha256.Sum256(raw)
	intent := PBMStorageWriteIntent{oid.Hex(), hex.EncodeToString(hash[:]), desired.SHA256(), desired.ManifestRevision(), epoch}
	if authority.BeforePBMStorageInsert(ctx, intent) != nil || ctx.Err() != nil {
		return fail("database-admission")
	}
	indexes, err := command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return fail("database-indexes-before")
	}
	found, err := command(ctx, pbmStorageFindCommand())
	if err != nil || !emptyPBMStorage(found) {
		return fail("database-empty")
	}
	if authority.RevalidatePBMStorageInsert(ctx, intent) != nil || ctx.Err() != nil {
		return fail("database-revalidate-before")
	}
	inserted, err := command(ctx, pbmStorageInsertCommand(raw))
	if err != nil || !acknowledgedPBMInsert(inserted) || ctx.Err() != nil {
		return fail("database-insert")
	}
	if authority.RevalidatePBMStorageInsert(ctx, intent) != nil {
		return fail("database-revalidate-after")
	}
	indexes, err = command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return fail("database-indexes-after")
	}
	found, err = command(ctx, pbmStorageFindCommand())
	if err != nil {
		return fail("database-readback")
	}
	hello, err = command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil {
		return fail("database-clock-after")
	}
	snapshot, err := parsePBMStorage(found, hello, id, desired, time.Now().UTC())
	if err != nil || snapshot.ConfigID != intent.ConfigID || snapshot.DocumentSHA256 != intent.DocumentSHA256 || snapshot.Epoch != intent.Epoch {
		return fail("database-verify")
	}
	if authority.RevalidatePBMStorageInsert(ctx, intent) != nil || ctx.Err() != nil || authority.RecordPBMStorageInsert(ctx, intent, snapshot) != nil {
		return fail("database-record")
	}
	return snapshot, nil
}

func acknowledgedPBMInsert(raw bson.Raw) bool {
	doc, err := document(raw, "ok n $clusterTime operationTime opTime electionId")
	if err != nil || !number(doc["ok"], 1) || !integer(doc["n"], 1) {
		return false
	}
	if election, present := doc["electionId"]; present {
		id, ok := election.ObjectIDOK()
		if !ok || id.IsZero() {
			return false
		}
	}
	if value, present := doc["opTime"]; present {
		op, err := subdocument(value, "ts t")
		if err != nil || len(op) != 2 {
			return false
		}
		if _, ok := timestamp(op["ts"]); !ok {
			return false
		}
		term, ok := op["t"].Int64OK()
		if !ok || term < 0 {
			return false
		}
	}
	return true
}

func emptyPBMStorage(raw bson.Raw) bool {
	doc, err := document(raw, "cursor ok $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return false
	}
	cursor, err := subdocument(doc["cursor"], "firstBatch id ns")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmConfig") {
		return false
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return false
	}
	items, err := batch.Values()
	return err == nil && len(items) == 0
}

func pbmStorageInsertCommand(raw bson.Raw) bson.D {
	return bson.D{{Key: "insert", Value: "pbmConfig"}, {Key: "documents", Value: bson.A{bson.Raw(raw)}}, {Key: "ordered", Value: true}, {Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
}
