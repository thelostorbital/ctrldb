// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestBackupAvailabilityAllowsOnlyCurrentPITR(t *testing.T) {
	_, _, id, now := heartbeatFixture()
	epoch := Timestamp{Seconds: uint32(now.Unix() - 100), Increment: 1}
	clock := Timestamp{Seconds: uint32(now.Unix()), Increment: 2}
	base := bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "type", Value: "pitr"}, {Key: "replset", Value: id.ReplicaSet}, {Key: "node", Value: id.MemberDNS + ":27017"}, {Key: "epoch", Value: bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}}, {Key: "hb", Value: bson.Timestamp{T: clock.Seconds - 5, I: 1}}}
	for _, fault := range []string{"pitr", "empty", "normal lock", "backup", "foreign node", "foreign epoch", "stale", "future", "duplicate", "unknown", "two locks", "cursor"} {
		t.Run(fault, func(t *testing.T) {
			d, collection := append(bson.D(nil), base...), "pbmLockOp"
			switch fault {
			case "normal lock":
				collection = "pbmLock"
			case "backup":
				d = setField(d, "type", "backup")
			case "foreign node":
				d = setField(d, "node", "other.example.internal:27017")
			case "foreign epoch":
				d = setField(d, "epoch", bson.Timestamp{T: epoch.Seconds, I: 2})
			case "stale":
				d = setField(d, "hb", bson.Timestamp{T: clock.Seconds - 31, I: 1})
			case "future":
				d = setField(d, "hb", bson.Timestamp{T: clock.Seconds + 1, I: 1})
			case "duplicate":
				d = append(d, bson.E{Key: "type", Value: "pitr"})
			case "unknown":
				d = setField(d, "unknown", true)
			}
			reply := storageReply(d)
			if fault == "empty" {
				reply = storageReply()
			}
			if fault == "two locks" {
				reply = storageReply(d, d)
			}
			reply = changeStorageField(reply, []string{"cursor", "ns"}, "admin."+collection)
			if fault == "cursor" {
				reply = changeStorageField(reply, []string{"cursor", "id"}, int64(1))
			}
			if backupLocksAvailable(rawBSON(t, reply), collection, id, epoch, clock) != (fault == "pitr" || fault == "empty") {
				t.Fatal("unsafe lock observation accepted", fault)
			}
		})
	}
}

func TestBackupAvailabilityBracketsLockReads(t *testing.T) {
	_, _, _, hello, id, _ := backupFixture(t)
	for _, fault := range []string{"none", "read failure", "regressed clock", "future heartbeat", "stale heartbeat", "changed member", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock, err := clusterClock(rawBSON(t, hello), time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			epoch := Timestamp{Seconds: clock.Seconds - 100, Increment: 1}
			calls := 0
			err = checkBackupAvailability(ctx, id, epoch, func(c bson.D) (bson.Raw, error) {
				calls++
				switch calls {
				case 1:
					if c[0].Key != "hello" {
						t.Fatal("missing opening identity check")
					}
					return rawBSON(t, hello), nil
				case 2, 3:
					collection := "pbmLock"
					if calls == 3 {
						collection = "pbmLockOp"
					}
					query := rawBSON(t, c)
					if c[0].Key != "find" || c[0].Value != collection || len(query.Lookup("filter").Document()) != 5 || !textIs(query.Lookup("readConcern", "level"), "majority") || !integer(query.Lookup("limit"), 2) || !integer(query.Lookup("batchSize"), 2) || !query.Lookup("singleBatch").Boolean() {
						t.Fatal("unbounded or filtered lock query")
					}
					if fault == "read failure" {
						return nil, errBackupDispatch
					}
					reply := storageReply()
					if calls == 3 {
						hb := bson.Timestamp{T: clock.Seconds, I: clock.Increment + 1}
						if fault == "future heartbeat" {
							hb.T++
						}
						if fault == "stale heartbeat" {
							hb.T -= 31
						}
						reply = storageReply(bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "type", Value: "pitr"}, {Key: "replset", Value: id.ReplicaSet}, {Key: "node", Value: id.MemberDNS + ":27017"}, {Key: "epoch", Value: bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}}, {Key: "hb", Value: hb}})
					}
					return rawBSON(t, changeStorageField(reply, []string{"cursor", "ns"}, "admin."+collection)), nil
				case 4:
					if c[0].Key != "hello" {
						t.Fatal("missing final identity check")
					}
					final := changeStorageField(hello, []string{"$clusterTime", "clusterTime"}, bson.Timestamp{T: clock.Seconds, I: clock.Increment + 2})
					if fault == "regressed clock" {
						final = changeStorageField(final, []string{"$clusterTime", "clusterTime"}, bson.Timestamp{T: clock.Seconds - 1, I: 1})
					}
					if fault == "changed member" {
						final = setField(final, "me", "foreign.example.internal:27017")
					}
					if fault == "cancel" {
						cancel()
					}
					return rawBSON(t, final), nil
				default:
					t.Fatal("unexpected operation or retry")
				}
				return nil, errBackupDispatch
			})
			if (err == nil) != (fault == "none") {
				t.Fatal("unexpected availability", fault, err)
			}
			if fault == "none" && calls != 4 {
				t.Fatal("missing observation")
			}
		})
	}
}
