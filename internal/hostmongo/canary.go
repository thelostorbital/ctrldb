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

var errCanary = errors.New("synthetic canary write unverified")

// The canary namespace is owned by CtrlDB. Applications never use it; every
// backup and PITR window therefore carries independently known synthetic data
// that an isolated restore can verify without reading the source host.
const (
	CanaryDatabase   = "ctrldb_canary"
	CanaryCollection = "ticks"
	canarySchema     = int32(1)
)

// CanaryReceipt identifies one synthetic document. Existing is true only when
// an identical document for the same second was already present.
type CanaryReceipt struct {
	ID               string    `json:"id"`
	At               time.Time `json:"at"`
	Existing         bool      `json:"existing"`
	ReadbackVerified bool      `json:"readbackVerified"`
}

// CanaryDocument is the exact document for one UTC second. Its _id is the
// RFC 3339 second, so ordering by _id is ordering by time.
func CanaryDocument(at time.Time) (bson.Raw, string, error) {
	if at.IsZero() || at.Location() != time.UTC || at.Nanosecond() != 0 {
		return nil, "", errCanary
	}
	id := at.Format(time.RFC3339)
	raw, err := bson.Marshal(bson.D{{Key: "_id", Value: id}, {Key: "at", Value: bson.NewDateTimeFromTime(at)}, {Key: "v", Value: canarySchema}})
	if err != nil {
		return nil, "", errCanary
	}
	return raw, id, nil
}

// WriteCanary inserts one synthetic document with majority, journaled write
// concern through the fixed loopback TLS connection, then reads it back with
// majority read concern. It never updates or deletes a canary.
func WriteCanary(ctx context.Context, id Identity, ca []byte, password host.Secret, at time.Time) (receipt CanaryReceipt, err error) {
	if ctx == nil || ctx.Err() != nil {
		return receipt, errCanary
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return receipt, errCanary
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return receipt, errCanary
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			receipt, err = CanaryReceipt{}, errCanary
		}
	}()
	return writeCanary(ctx, id, at, func(ctx context.Context, database string, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database(database), command)
	})
}

func writeCanary(ctx context.Context, id Identity, at time.Time, command func(context.Context, string, bson.D) (bson.Raw, error)) (CanaryReceipt, error) {
	fail := func() (CanaryReceipt, error) { return CanaryReceipt{}, errCanary }
	if ctx == nil || ctx.Err() != nil || command == nil || !id.valid() {
		return fail()
	}
	raw, key, err := CanaryDocument(at)
	if err != nil {
		return fail()
	}
	hello, err := command(ctx, "admin", bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return fail()
	}
	if _, err := clusterClock(hello, at); err != nil {
		return fail()
	}
	insert := bson.D{{Key: "insert", Value: CanaryCollection}, {Key: "documents", Value: bson.A{raw}}, {Key: "ordered", Value: true},
		{Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "j", Value: true}, {Key: "wtimeout", Value: int32(5000)}}}}
	reply, err := command(ctx, CanaryDatabase, insert)
	if err != nil {
		return fail()
	}
	receipt := CanaryReceipt{ID: key, At: at}
	switch {
	case acknowledgedPBMInsert(reply):
	case duplicateCanaryInsert(reply):
		receipt.Existing = true
	default:
		return fail()
	}
	find := bson.D{{Key: "find", Value: CanaryCollection}, {Key: "filter", Value: bson.D{{Key: "_id", Value: key}}},
		{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
	found, err := command(ctx, CanaryDatabase, find)
	if err != nil || ctx.Err() != nil || !backupDispatchReadback(found, raw, CanaryDatabase+"."+CanaryCollection) {
		return fail()
	}
	receipt.ReadbackVerified = true
	return receipt, nil
}

// duplicateCanaryInsert accepts only the single duplicate-key write error of
// an otherwise successful reply; any other error or count is a failure.
func duplicateCanaryInsert(raw bson.Raw) bool {
	doc, err := document(raw, "ok n writeErrors $clusterTime operationTime opTime electionId")
	if err != nil || !number(doc["ok"], 1) || !integer(doc["n"], 0) {
		return false
	}
	errorsArray, ok := doc["writeErrors"].ArrayOK()
	if !ok {
		return false
	}
	values, err := errorsArray.Values()
	if err != nil || len(values) != 1 {
		return false
	}
	entry, err := subdocument(values[0], "index code errmsg keyPattern keyValue")
	return err == nil && integer(entry["index"], 0) && integer(entry["code"], 11000)
}
