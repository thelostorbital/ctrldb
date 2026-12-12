// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"go.mongodb.org/mongo-driver/v2/bson"
	"testing"
)

func TestBackupProgressRejectsDriftWithoutClaimingCompletion(t *testing.T) {
	desired, want, complete, hello, id, now := backupFixture(t)
	clock, err := clusterClock(rawBSON(t, hello), now)
	if err != nil {
		t.Fatal(err)
	}
	base := bson.D{}
	for _, e := range complete {
		switch e.Key {
		case "start_ts", "last_transition_ts", "first_write_ts", "last_write_ts", "size", "replsets", "error":
			continue
		}
		base = append(base, e)
	}
	base = append(base, bson.E{Key: "hb", Value: bson.Timestamp{T: clock.Seconds, I: 1}})
	for _, fault := range []string{"starting", "running", "dumpDone", "done", "error", "canceled", "absent", "stale", "future", "foreign name", "foreign opid", "physical", "version", "profile", "credentials", "unknown status", "unknown field", "duplicate", "two records", "cursor", "namespace"} {
		t.Run(fault, func(t *testing.T) {
			d := setField(append(bson.D(nil), base...), "status", "running")
			valid := false
			switch fault {
			case "starting", "running", "dumpDone", "done", "error", "canceled":
				d = setField(d, "status", fault)
				valid = true
			case "absent":
				valid = true
			case "stale":
				d = setField(d, "hb", bson.Timestamp{T: clock.Seconds - 31, I: 1})
			case "future":
				d = setField(d, "hb", bson.Timestamp{T: clock.Seconds + 1, I: 1})
			case "foreign name":
				d = setField(d, "name", "foreign")
			case "foreign opid":
				d = setField(d, "opid", "ffffffffffffffffffffffff")
			case "physical":
				d = setField(d, "type", "physical")
			case "version":
				d = setField(d, "pbm_version", "unknown")
			case "profile":
				d = changeStorageField(d, []string{"store", "profile"}, true)
			case "credentials":
				d = changeStorageField(d, []string{"store", "gcs", "credentials"}, "synthetic-secret")
			case "unknown status":
				d = setField(d, "status", "unrecognized")
			case "unknown field":
				d = setField(d, "unknown", true)
			case "duplicate":
				d = append(d, bson.E{Key: "status", Value: "running"})
			}
			reply := backupReply(d)
			if fault == "absent" {
				reply = backupReply()
			}
			if fault == "two records" {
				reply = backupReply(d, d)
			}
			if fault == "cursor" {
				reply = changeStorageField(reply, []string{"cursor", "id"}, int64(1))
			}
			if fault == "namespace" {
				reply = changeStorageField(reply, []string{"cursor", "ns"}, "admin.foreign")
			}
			got, err := parseBackupProgress(rawBSON(t, reply), id, desired, want, clock, now)
			if (err == nil) != valid {
				t.Fatal("wrong progress decision", fault, err)
			}
			if !valid && got != (BackupProgress{}) {
				t.Fatal("invalid partial observation leaked")
			}
			if valid && (got.Backup != want || got.ObservedAt != now) {
				t.Fatal("identity lost")
			}
			if fault == "absent" && (got.Status != "not-observed" || got.MetadataID != "") {
				t.Fatal("missing metadata claimed effect")
			}
		})
	}
}
func TestBackupProgressReadsAreBoundedAndNeverMutate(t *testing.T) {
	desired, want, _, hello, id, _ := backupFixture(t)
	for _, fault := range []string{"none", "read error", "changed host", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			got, err := observePBMBackupProgress(ctx, id, desired, want, func(c bson.D) (bson.Raw, error) {
				calls++
				if calls == 2 {
					raw := rawBSON(t, c)
					if !textIs(raw.Lookup("find"), "pbmBackups") || !integer(raw.Lookup("limit"), 2) || !raw.Lookup("singleBatch").Boolean() || !textIs(raw.Lookup("readConcern", "level"), "majority") {
						t.Fatal("unsafe query")
					}
					projection := raw.Lookup("projection").Document()
					if projection.Lookup("store.gcs.credentials").Type != 0 || projection.Lookup("error").Type != 0 || projection.Lookup("store").Type != 0 {
						t.Fatal("credentials or free-form errors projected")
					}
					if fault == "read error" {
						return nil, errBackupObservation
					}
					if fault == "canceled" {
						cancel()
					}
					return rawBSON(t, backupReply()), nil
				}
				if (calls != 1 && calls != 3) || c[0].Key != "hello" {
					t.Fatal("unexpected mutation or retry")
				}
				if calls == 3 && fault == "changed host" {
					return rawBSON(t, setField(hello, "me", "foreign.example.internal:27017")), nil
				}
				return rawBSON(t, hello), nil
			})
			if fault == "none" {
				if err != nil || got.Status != "not-observed" || calls != 3 {
					t.Fatal("valid read failed", err)
				}
			} else if err == nil || got != (BackupProgress{}) {
				t.Fatal("failure admitted")
			}
		})
	}
}
