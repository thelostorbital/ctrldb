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

func TestPBMPITRDrainRequiresPausedConfigEmptyLocksAndCoveredBoundary(t *testing.T) {
	for _, fault := range []string{"", "enabled", "wrong config", "changed config", "missing config", "indexes", "late indexes", "active lock", "stale lock", "late lock", "lock cursor", "lock namespace", "missing chunks", "short coverage", "chunk drift", "clock regression", "read failure", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			desired, backup, backupDoc, hello, id, now := backupFixture(t)
			_, config := storageFixture(t)
			boundary := Timestamp{Seconds: uint32(now.Unix() - 2), Increment: 2}
			config = changeStorageField(config, []string{"pitr", "enabled"}, false)
			config = setField(config, "epoch", bson.Timestamp{T: boundary.Seconds, I: boundary.Increment})
			expected, err := maintenancePBMProjection(desired, false)
			if err != nil {
				t.Fatal(err)
			}
			state, err := parsePBMStorageExpected(rawBSON(t, storageReply(config)), rawBSON(t, hello), id, desired, expected, now)
			if err != nil {
				t.Fatal(err)
			}
			paused := PBMPITRMaintenanceState{state, false}
			if fault == "enabled" {
				paused.Enabled = true
			}
			if fault == "wrong config" {
				paused.Storage.ConfigID = bson.NewObjectID().Hex()
			}
			anchor, _ := timestamp(rawBSON(t, backupDoc).Lookup("last_write_ts"))
			clock, _ := timestamp(rawBSON(t, hello).Lookup("$clusterTime", "clusterTime"))
			end := clock
			if fault == "short coverage" {
				end = Timestamp{Seconds: boundary.Seconds, Increment: boundary.Increment - 1}
			}
			chunk := windowChunk(id, anchor, end, 128)
			primary, profile := storageIndexFixture()
			calls, configs, locks, chunks, indexes := 0, 0, 0, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got, err := observePBMPITRDrain(ctx, id, desired, paused, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
				calls++
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				switch c[0].Key {
				case "hello":
					h := hello
					if fault == "clock regression" && configs == 2 {
						h = setField(h, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: clock.Seconds - 1, I: 1}}})
					}
					return rawBSON(t, h), nil
				case "listIndexes":
					indexes++
					if fault == "indexes" || (fault == "late indexes" && indexes == 4) {
						return rawBSON(t, storageReply(primary)), nil
					}
					return rawBSON(t, storageReply(primary, profile)), nil
				case "count":
					if c[0].Value != "pbmPITRChunks" {
						t.Fatal("unexpected count")
					}
					n := 1
					if fault == "missing chunks" {
						n = 0
					}
					return rawBSON(t, bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: n}}), nil
				case "find":
					switch c[0].Value {
					case "pbmConfig":
						configs++
						doc := config
						if fault == "missing config" {
							return rawBSON(t, storageReply()), nil
						}
						if fault == "changed config" && configs == 2 {
							doc = changeStorageField(doc, []string{"pitr", "enabled"}, true)
						}
						return rawBSON(t, storageReply(doc)), nil
					case "pbmLock", "pbmLockOp":
						locks++
						q := rawBSON(t, c)
						if len(q.Lookup("filter").Document()) != 5 || !textIs(q.Lookup("readConcern", "level"), "majority") || !integer(q.Lookup("limit"), 1) || !integer(q.Lookup("batchSize"), 1) || !boolean(q.Lookup("singleBatch"), true) {
							t.Fatal("filtered/unbounded lock read")
						}
						reply := storageReply()
						if fault == "active lock" || fault == "stale lock" || (fault == "late lock" && locks == 4) {
							hb := clock
							if fault == "stale lock" {
								hb.Seconds -= 3600
							}
							reply = storageReply(bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "type", Value: "pitr"}, {Key: "hb", Value: bson.Timestamp{T: hb.Seconds, I: hb.Increment}}})
						}
						reply = changeStorageField(reply, []string{"cursor", "ns"}, "admin."+c[0].Value.(string))
						if fault == "lock cursor" {
							reply = changeStorageField(reply, []string{"cursor", "id"}, int64(1))
						}
						if fault == "lock namespace" {
							reply = changeStorageField(reply, []string{"cursor", "ns"}, "admin.pbmConfig")
						}
						if fault == "read failure" {
							return nil, errors.New("synthetic failure")
						}
						if fault == "cancel" {
							cancel()
						}
						return rawBSON(t, reply), nil
					case "pbmBackups":
						return rawBSON(t, backupReply(backupDoc)), nil
					case "pbmPITRChunks":
						chunks++
						if fault == "missing chunks" {
							return rawBSON(t, pitrReply()), nil
						}
						doc := chunk
						if fault == "chunk drift" && chunks == 2 {
							doc = setField(doc, "_id", bson.NewObjectID())
						}
						return rawBSON(t, pitrReply(doc)), nil
					}
				}
				t.Fatal("unexpected mutation/command", c[0].Key, c[0].Value)
				return nil, errors.New("unexpected")
			})
			if fault == "" {
				if err != nil || got.Paused.Enabled || got.Paused.Storage.DocumentSHA256 != state.DocumentSHA256 || got.Window.End != clock || got.Window.Chunks != 1 || configs != 2 || locks != 4 || chunks != 2 || indexes != 4 {
					t.Fatal("incomplete drain observation", err, configs, locks, chunks, indexes)
				}
			} else if err == nil || got != (PBMPITRDrainObservation{}) {
				t.Fatal("unsafe drain accepted", err)
			}
			if fault == "enabled" && calls != 0 {
				t.Fatal("enabled state performed reads")
			}
		})
	}
}

// Live attempt 158: PBM needs tens of seconds after the pause to upload the
// final chunk and release its lock, so the drain observation is repeated.
func TestPBMPITRDrainRepeatsUntilPassOrDeadline(t *testing.T) {
	passed := PBMPITRDrainObservation{ObservedAt: time.Now().UTC()}
	calls := 0
	got, err := awaitPBMPITRDrain(context.Background(), time.Millisecond, func(context.Context) (PBMPITRDrainObservation, error) {
		calls++
		if calls < 3 {
			return PBMPITRDrainObservation{ObservedAt: time.Now().UTC()}, errStorageObservation
		}
		return passed, nil
	})
	if err != nil || calls != 3 || !got.ObservedAt.Equal(passed.ObservedAt) {
		t.Fatal("drain did not wait for a passing observation", err, calls)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	calls = 0
	got, err = awaitPBMPITRDrain(ctx, 5*time.Millisecond, func(context.Context) (PBMPITRDrainObservation, error) {
		calls++
		return PBMPITRDrainObservation{ObservedAt: time.Now().UTC()}, errStorageObservation
	})
	if err == nil || calls < 2 || !got.ObservedAt.IsZero() || ctx.Err() == nil {
		t.Fatal("refused drain escaped its deadline or returned a partial observation", err, calls)
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	calls = 0
	if _, err := awaitPBMPITRDrain(cancelled, time.Millisecond, func(context.Context) (PBMPITRDrainObservation, error) {
		calls++
		return passed, nil
	}); err == nil || calls != 0 {
		t.Fatal("cancelled drain observed", err, calls)
	}
}
