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

// CanaryObservation is the newest synthetic canary and the total count read
// with majority read concern. Zero Count means no canary exists; Newest is
// then empty. It proves which synthetic data a restored node holds, not how
// it got there.
type CanaryObservation struct {
	Newest     string    `json:"newest,omitempty"`
	NewestAt   time.Time `json:"newestAt,omitzero"`
	Count      int64     `json:"count"`
	ObservedAt time.Time `json:"observedAt"`
}

// ObserveCanaries reads the canary namespace through the fixed loopback TLS
// connection. It never writes.
func ObserveCanaries(ctx context.Context, id Identity, ca []byte, password host.Secret) (observation CanaryObservation, err error) {
	if ctx == nil || ctx.Err() != nil {
		return observation, errCanary
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return observation, errCanary
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return observation, errCanary
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			observation, err = CanaryObservation{}, errCanary
		}
	}()
	return observeCanaries(ctx, id, func(ctx context.Context, database string, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database(database), command)
	}, func() time.Time { return walltime.Now() })
}

func observeCanaries(ctx context.Context, id Identity, command func(context.Context, string, bson.D) (bson.Raw, error), clock func() time.Time) (CanaryObservation, error) {
	fail := func() (CanaryObservation, error) { return CanaryObservation{}, errCanary }
	if ctx == nil || ctx.Err() != nil || command == nil || clock == nil || !id.valid() {
		return fail()
	}
	hello, err := command(ctx, "admin", bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return fail()
	}
	majority := bson.D{{Key: "level", Value: "majority"}}
	counted, err := command(ctx, CanaryDatabase, bson.D{{Key: "count", Value: CanaryCollection}, {Key: "readConcern", Value: majority}})
	if err != nil {
		return fail()
	}
	doc, err := document(counted, "n ok $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	count, ok := doc["n"].AsInt64OK()
	if !ok || count < 0 {
		return fail()
	}
	find := bson.D{{Key: "find", Value: CanaryCollection}, {Key: "filter", Value: bson.D{}}, {Key: "sort", Value: bson.D{{Key: "_id", Value: int32(-1)}}},
		{Key: "readConcern", Value: majority}, {Key: "limit", Value: int64(1)}, {Key: "batchSize", Value: int32(1)}, {Key: "singleBatch", Value: true}}
	found, err := command(ctx, CanaryDatabase, find)
	if err != nil {
		return fail()
	}
	reply, err := document(found, "ok cursor $clusterTime operationTime")
	if err != nil || !number(reply["ok"], 1) {
		return fail()
	}
	cursor, err := subdocument(reply["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], CanaryDatabase+"."+CanaryCollection) {
		return fail()
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := batch.Values()
	if err != nil || len(items) > 1 || (len(items) == 0) != (count == 0) {
		return fail()
	}
	observation := CanaryObservation{Count: count}
	if len(items) == 1 {
		actual, ok := items[0].DocumentOK()
		key, keyOK := actual.Lookup("_id").StringValueOK()
		if !ok || !keyOK {
			return fail()
		}
		at, err := time.Parse(time.RFC3339, key)
		if err != nil || at.Format(time.RFC3339) != key {
			return fail()
		}
		expected, _, err := CanaryDocument(at.UTC())
		if err != nil || !samePBMDocument(actual, expected) {
			return fail()
		}
		observation.Newest, observation.NewestAt = key, at.UTC()
	}
	now := clock()
	if ctx.Err() != nil || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	observation.ObservedAt = now
	return observation, nil
}
