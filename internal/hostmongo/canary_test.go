// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func canaryReplies(t *testing.T, hello bson.D, insert bson.D, found bson.D) func(context.Context, string, bson.D) (bson.Raw, error) {
	return func(_ context.Context, database string, command bson.D) (bson.Raw, error) {
		switch command[0].Key {
		case "hello":
			if database != "admin" {
				t.Fatal("hello database", database)
			}
			return rawBSON(t, hello), nil
		case "insert":
			if database != CanaryDatabase || command[0].Value != CanaryCollection {
				t.Fatal("insert namespace", database, command[0].Value)
			}
			if insert == nil {
				return nil, errors.New("lost")
			}
			return rawBSON(t, insert), nil
		case "find":
			if database != CanaryDatabase {
				t.Fatal("find database", database)
			}
			return rawBSON(t, found), nil
		}
		t.Fatal("unexpected command", command[0].Key)
		return nil, nil
	}
}

func canaryFound(t *testing.T, docs ...bson.Raw) bson.D {
	items := bson.A{}
	for _, d := range docs {
		items = append(items, d)
	}
	return bson.D{{Key: "ok", Value: float64(1)}, {Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: items}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: CanaryDatabase + "." + CanaryCollection}}}}
}

func TestCanaryWriteInsertsAndReadsBackExactDocument(t *testing.T) {
	_, hello, id, now := heartbeatFixture()
	raw, key, err := CanaryDocument(now)
	if err != nil || key != "2026-09-17T01:00:00Z" {
		t.Fatal("document", key, err)
	}
	ok := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(1)}}
	got, err := writeCanary(context.Background(), id, now, canaryReplies(t, hello, ok, canaryFound(t, raw)))
	if err != nil || got.ID != key || got.Existing || !got.ReadbackVerified || !got.At.Equal(now) {
		t.Fatal("canary", got, err)
	}
	duplicate := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(0)}, {Key: "writeErrors", Value: bson.A{bson.D{{Key: "index", Value: int32(0)}, {Key: "code", Value: int32(11000)}, {Key: "errmsg", Value: "E11000"}}}}}
	got, err = writeCanary(context.Background(), id, now, canaryReplies(t, hello, duplicate, canaryFound(t, raw)))
	if err != nil || !got.Existing || !got.ReadbackVerified {
		t.Fatal("identical existing canary refused", got, err)
	}
}

func TestCanaryWriteRefusesEveryUnverifiedOutcome(t *testing.T) {
	for _, fault := range []string{"nonsecond", "local", "zero", "secondary", "foreign", "skew", "lost", "denied", "other write error", "two errors", "different existing", "missing readback", "extra readback", "wrong namespace", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			_, hello, id, now := heartbeatFixture()
			at := now
			raw, _, _ := CanaryDocument(now)
			insert := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(1)}}
			found := canaryFound(t, raw)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dup := func(code int32, n int) bson.D {
				errs := bson.A{}
				for range n {
					errs = append(errs, bson.D{{Key: "index", Value: int32(0)}, {Key: "code", Value: code}})
				}
				return bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(0)}, {Key: "writeErrors", Value: errs}}
			}
			switch fault {
			case "nonsecond":
				at = now.Add(time.Millisecond)
			case "local":
				at = now.In(time.FixedZone("other", 3600))
			case "zero":
				at = time.Time{}
			case "secondary":
				hello = setField(hello, "isWritablePrimary", false)
			case "foreign":
				hello = setField(hello, "me", "other.example.internal:27017")
			case "skew":
				at = now.Add(2 * time.Minute)
			case "lost":
				insert = nil
			case "denied":
				insert = bson.D{{Key: "ok", Value: float64(0)}, {Key: "errmsg", Value: "unauthorized"}, {Key: "code", Value: int32(13)}}
			case "other write error":
				insert = dup(121, 1)
			case "two errors":
				insert = dup(11000, 2)
			case "different existing":
				insert = dup(11000, 1)
				other, _ := bson.Marshal(bson.D{{Key: "_id", Value: "2026-09-17T01:00:00Z"}, {Key: "at", Value: bson.NewDateTimeFromTime(now)}, {Key: "v", Value: int32(2)}})
				found = canaryFound(t, other)
			case "missing readback":
				found = canaryFound(t)
			case "extra readback":
				found = canaryFound(t, raw, raw)
			case "wrong namespace":
				found = setField(found, "cursor", bson.D{{Key: "firstBatch", Value: bson.A{raw}}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: "app.ticks"}})
			case "cancelled":
				cancel()
			}
			if got, err := writeCanary(ctx, id, at, canaryReplies(t, hello, insert, found)); err == nil || got.ReadbackVerified {
				t.Fatal("unverified canary accepted", got)
			}
		})
	}
}

func canaryObserveCommands(t *testing.T, hello bson.D, count bson.D, found bson.D) func(context.Context, string, bson.D) (bson.Raw, error) {
	return func(_ context.Context, database string, command bson.D) (bson.Raw, error) {
		switch command[0].Key {
		case "hello":
			return rawBSON(t, hello), nil
		case "count":
			if database != CanaryDatabase {
				t.Fatal("count database")
			}
			return rawBSON(t, count), nil
		case "find":
			return rawBSON(t, found), nil
		}
		t.Fatal("write or unexpected command", command[0].Key)
		return nil, nil
	}
}

func TestCanaryObservationReportsNewestAndCount(t *testing.T) {
	_, hello, id, now := heartbeatFixture()
	raw, key, _ := CanaryDocument(now.Add(-time.Minute))
	count := bson.D{{Key: "n", Value: int32(7)}, {Key: "ok", Value: float64(1)}}
	got, err := observeCanaries(context.Background(), id, canaryObserveCommands(t, hello, count, canaryFound(t, raw)), func() time.Time { return now })
	if err != nil || got.Newest != key || !got.NewestAt.Equal(now.Add(-time.Minute)) || got.Count != 7 || !got.ObservedAt.Equal(now) {
		t.Fatal("observation", got, err)
	}
	empty := bson.D{{Key: "n", Value: int32(0)}, {Key: "ok", Value: float64(1)}}
	got, err = observeCanaries(context.Background(), id, canaryObserveCommands(t, hello, empty, canaryFound(t)), func() time.Time { return now })
	if err != nil || got.Count != 0 || got.Newest != "" {
		t.Fatal("empty observation", got, err)
	}
}

func TestCanaryObservationRefusesInconsistentReads(t *testing.T) {
	for _, fault := range []string{"secondary", "count without document", "document without count", "foreign document", "extra field", "nonsecond id", "local clock", "two documents", "negative"} {
		t.Run(fault, func(t *testing.T) {
			_, hello, id, now := heartbeatFixture()
			raw, _, _ := CanaryDocument(now)
			count := bson.D{{Key: "n", Value: int32(3)}, {Key: "ok", Value: float64(1)}}
			found := canaryFound(t, raw)
			clock := func() time.Time { return now }
			switch fault {
			case "secondary":
				hello = setField(hello, "isWritablePrimary", false)
			case "count without document":
				found = canaryFound(t)
			case "document without count":
				count = setField(count, "n", int32(0))
			case "foreign document":
				other, _ := bson.Marshal(bson.D{{Key: "_id", Value: now.Format(time.RFC3339)}, {Key: "at", Value: bson.NewDateTimeFromTime(now.Add(time.Second))}, {Key: "v", Value: int32(1)}})
				found = canaryFound(t, other)
			case "extra field":
				other, _ := bson.Marshal(bson.D{{Key: "_id", Value: now.Format(time.RFC3339)}, {Key: "at", Value: bson.NewDateTimeFromTime(now)}, {Key: "v", Value: int32(1)}, {Key: "x", Value: 1}})
				found = canaryFound(t, other)
			case "nonsecond id":
				other, _ := bson.Marshal(bson.D{{Key: "_id", Value: "2026-09-17T01:00:00.5Z"}, {Key: "at", Value: bson.NewDateTimeFromTime(now)}, {Key: "v", Value: int32(1)}})
				found = canaryFound(t, other)
			case "local clock":
				clock = func() time.Time { return now.In(time.FixedZone("x", 60)) }
			case "two documents":
				found = canaryFound(t, raw, raw)
			case "negative":
				count = setField(count, "n", int32(-1))
			}
			if got, err := observeCanaries(context.Background(), id, canaryObserveCommands(t, hello, count, found), clock); err == nil {
				t.Fatal("inconsistent canary observation accepted", got)
			}
		})
	}
}
