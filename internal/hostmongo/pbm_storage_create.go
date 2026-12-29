// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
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
	opts, err := clientOptions(id, ca, password, walltime.Now())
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
	// The one-shot API retains its original shared caller deadline. The same
	// database state machine also supports fresh, independently authorized host
	// steps without duplicating the insertion or validation implementation.
	s := &PBMStorageCreation{id: id, desired: desired, authority: authority, command: command}
	defer func() { _ = s.Close() }()
	var progress PBMStorageCreationProgress
	for _, step := range PBMStorageCreationSteps() {
		var err error
		progress, err = s.Advance(ctx, step)
		if err != nil {
			return PBMStorageSnapshot{}, err
		}
	}
	return progress.Observed, nil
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
