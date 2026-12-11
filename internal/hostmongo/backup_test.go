// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func backupFixture(t *testing.T) (host.PBMStorageConfiguration, BackupIdentity, bson.D, bson.D, Identity, time.Time) {
	t.Helper()
	desired, _ := storageFixture(t)
	_, hello, id, _ := heartbeatFixture()
	now := time.Now().UTC().Truncate(time.Second)
	hello = setField(hello, "localTime", now)
	hello = setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: uint32(now.Unix()), I: 2}}})
	want := BackupIdentity{"2026-09-24T01:00:00Z", "1234567890abcdef12345678"}
	storage, err := expectedPBMStorage(desired)
	if err != nil {
		t.Fatal(err)
	}
	gcs := storage.Lookup("storage", "gcs").Document()
	first, last := bson.Timestamp{T: uint32(now.Unix() - 30), I: 1}, bson.Timestamp{T: uint32(now.Unix() - 10), I: 1}
	member := bson.D{{Key: "name", Value: id.ReplicaSet}, {Key: "node", Value: id.MemberDNS + ":27017"}, {Key: "status", Value: "done"}, {Key: "start_ts", Value: now.Unix() - 39}, {Key: "last_transition_ts", Value: now.Unix() - 5}, {Key: "first_write_ts", Value: first}, {Key: "last_write_ts", Value: last}, {Key: "error", Value: ""}}
	doc := bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "name", Value: want.Name}, {Key: "opid", Value: want.OperationID}, {Key: "type", Value: "logical"}, {Key: "compression", Value: "s2"}, {Key: "status", Value: "done"}, {Key: "start_ts", Value: now.Unix() - 40}, {Key: "last_transition_ts", Value: now.Unix() - 4}, {Key: "first_write_ts", Value: first}, {Key: "last_write_ts", Value: last}, {Key: "size", Value: int64(4096)}, {Key: "pbm_version", Value: pbmVersion}, {Key: "mongodb_version", Value: mongoVersion}, {Key: "fcv", Value: "8.0"}, {Key: "store", Value: bson.D{{Key: "type", Value: "gcs"}, {Key: "gcs", Value: bson.D{{Key: "bucket", Value: gcs.Lookup("bucket").StringValue()}, {Key: "prefix", Value: gcs.Lookup("prefix").StringValue()}}}}}, {Key: "replsets", Value: bson.A{member}}, {Key: "error", Value: ""}}
	return desired, want, doc, hello, id, now
}
func backupReply(docs ...bson.D) bson.D {
	return changeStorageField(storageReply(docs...), []string{"cursor", "ns"}, "admin.pbmBackups")
}
func TestBackupCompletionRejectsUntrustedMetadata(t *testing.T) {
	desired, want, doc, hello, id, now := backupFixture(t)
	got, err := parseBackupSnapshot(rawBSON(t, backupReply(doc)), rawBSON(t, hello), id, desired, want, now)
	if err != nil || got.Name != want.Name || got.OperationID != want.OperationID || got.Size != 4096 || len(got.MetadataSHA256) != 64 {
		t.Fatal("valid completion metadata rejected", err)
	}
	// PBM sets an empty error on each state change; a record without it is
	// also complete.
	withoutError := func(d bson.D) bson.D {
		kept := bson.D{}
		for _, e := range d {
			if e.Key != "error" {
				kept = append(kept, e)
			}
		}
		return kept
	}
	withoutErrors := withoutError(doc)
	for i, e := range withoutErrors {
		if e.Key == "replsets" {
			withoutErrors[i].Value = bson.A{withoutError(e.Value.(bson.A)[0].(bson.D))}
		}
	}
	if _, err := parseBackupSnapshot(rawBSON(t, backupReply(withoutErrors)), rawBSON(t, hello), id, desired, want, now); err != nil {
		t.Fatal("completion without error fields rejected", err)
	}
	for _, fault := range []string{"pending", "error", "error type", "member error", "foreign name", "foreign opid", "physical", "profile", "partial", "wrong bucket", "credentials", "extra member", "foreign node", "member pending", "member clock", "future", "zero size", "wrong size type", "version", "duplicate", "unknown", "empty", "extra", "cursor", "namespace", "clock regression"} {
		t.Run(fault, func(t *testing.T) {
			d := append(bson.D(nil), doc...)
			switch fault {
			case "pending":
				d = setField(d, "status", "running")
			case "error":
				d = setField(d, "error", "synthetic-secret-do-not-return")
			case "error type":
				d = setField(d, "error", false)
			case "foreign name":
				d = setField(d, "name", "other")
			case "foreign opid":
				d = setField(d, "opid", strings.Repeat("f", 24))
			case "physical":
				d = setField(d, "type", "physical")
			case "profile":
				d = changeStorageField(d, []string{"store", "profile"}, true)
			case "partial":
				d = setField(d, "nss", bson.A{"synthetic.collection"})
			case "wrong bucket":
				d = changeStorageField(d, []string{"store", "gcs", "bucket"}, "foreign-bucket")
			case "credentials":
				d = changeStorageField(d, []string{"store", "gcs", "credentials"}, bson.D{{Key: "privateKey", Value: "synthetic-secret"}})
			case "future":
				d = setField(d, "last_transition_ts", now.Unix()+1)
			case "zero size":
				d = setField(d, "size", int64(0))
			case "wrong size type":
				d = setField(d, "size", float64(4096))
			case "version":
				d = setField(d, "pbm_version", "unknown")
			case "duplicate":
				d = append(d, bson.E{Key: "status", Value: "done"})
			case "unknown":
				d = setField(d, "unknown", true)
			case "clock regression":
				d = setField(d, "first_write_ts", bson.Timestamp{T: uint32(now.Unix()), I: 1})
			case "extra member", "foreign node", "member pending", "member clock", "member error":
				var rs bson.D
				for _, e := range d {
					if e.Key == "replsets" {
						rs = append(bson.D(nil), e.Value.(bson.A)[0].(bson.D)...)
					}
				}
				switch fault {
				case "foreign node":
					rs = setField(rs, "node", "other.example.internal:27017")
				case "member pending":
					rs = setField(rs, "status", "running")
				case "member clock":
					rs = setField(rs, "last_transition_ts", now.Unix())
				case "member error":
					rs = setField(rs, "error", "synthetic member failure")
				}
				members := bson.A{rs}
				if fault == "extra member" {
					members = append(members, rs)
				}
				d = setField(d, "replsets", members)
			}
			reply := backupReply(d)
			switch fault {
			case "empty":
				reply = backupReply()
			case "extra":
				reply = backupReply(d, d)
			case "cursor":
				reply = changeStorageField(reply, []string{"cursor", "id"}, int64(1))
			case "namespace":
				reply = changeStorageField(reply, []string{"cursor", "ns"}, "other.pbmBackups")
			}
			got, err := parseBackupSnapshot(rawBSON(t, reply), rawBSON(t, hello), id, desired, want, now)
			if err != errBackupObservation || got != (BackupSnapshot{}) {
				t.Fatal("unsafe metadata accepted", fault)
			}
		})
	}
}

func TestBackupObserverUsesBoundedCredentialFreeReads(t *testing.T) {
	desired, want, doc, hello, id, _ := backupFixture(t)
	for _, fault := range []string{"none", "metadata drift", "transport", "canceled", "stale clock"} {
		t.Run(fault, func(t *testing.T) {
			calls, finds := 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observed, err := observePBMBackup(ctx, id, desired, want, func(_ context.Context, command bson.D) (bson.Raw, error) {
				calls++
				if command[0].Key == "hello" {
					if fault == "stale clock" {
						return rawBSON(t, setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: 1, I: 1}}})), nil
					}
					return rawBSON(t, hello), nil
				}
				if command[0].Key != "find" {
					t.Fatal("observer issued mutation")
				}
				finds++
				raw := rawBSON(t, command)
				projection := raw.Lookup("projection").Document()
				if _, err := projection.LookupErr("store"); err == nil {
					t.Fatal("unbounded store projection")
				}
				if _, err := projection.LookupErr("store.gcs.credentials"); err == nil {
					t.Fatal("credentials requested")
				}
				if !raw.Lookup("singleBatch").Boolean() || raw.Lookup("limit").Int64() != 2 || raw.Lookup("readConcern", "level").StringValue() != "majority" {
					t.Fatal("unsafe read limits")
				}
				if fault == "transport" {
					return nil, errObservation
				}
				if fault == "canceled" {
					cancel()
				}
				current := doc
				if fault == "metadata drift" && finds == 2 {
					current = setField(doc, "_id", bson.NewObjectID())
				}
				return rawBSON(t, backupReply(current)), nil
			})
			if fault == "none" {
				if err != nil || observed.Name != want.Name || calls != 4 {
					t.Fatal("read path failed", err)
				}
			} else if err != errBackupObservation || observed != (BackupSnapshot{}) {
				t.Fatal("uncertain read accepted")
			}
		})
	}
}

func TestCopiedBackupRequiresTheSourceMemberAndCopiedStorage(t *testing.T) {
	desired, want, doc, hello, source, now := backupFixture(t)
	target := Identity{ReplicaSet: source.ReplicaSet, MemberDNS: "restore.example.internal"}
	hello = setField(setField(setField(hello, "me", target.MemberDNS+":27017"), "primary", target.MemberDNS+":27017"), "hosts", bson.A{target.MemberDNS + ":27017"})
	sourceMember := source.MemberDNS + ":27017"
	if got, err := parseBackupSnapshotFrom(rawBSON(t, backupReply(doc)), rawBSON(t, hello), target, sourceMember, desired, want, now); err != nil || got.Name != want.Name {
		t.Fatal("copied backup written by the source member rejected", err)
	}
	if _, err := parseBackupSnapshot(rawBSON(t, backupReply(doc)), rawBSON(t, hello), target, desired, want, now); err == nil {
		t.Fatal("source-written backup accepted as the target's own")
	}
	if _, err := parseBackupSnapshotFrom(rawBSON(t, backupReply(doc)), rawBSON(t, hello), target, "other.example.internal:27017", desired, want, now); err == nil {
		t.Fatal("foreign source member accepted")
	}
	// Before resync the entry still names the source's own storage.
	original := setField(doc, "store", bson.D{{Key: "type", Value: "gcs"}, {Key: "gcs", Value: bson.D{{Key: "bucket", Value: "source-home"}, {Key: "prefix", Value: "r1"}}}})
	if _, err := parseBackupSnapshotFrom(rawBSON(t, backupReply(original)), rawBSON(t, hello), target, sourceMember, desired, want, now); err == nil {
		t.Fatal("entry still bound to the source storage accepted")
	}
	if _, err := ObserveCopiedPBMBackup(context.Background(), target, nil, host.Secret{}, desired, want, target.MemberDNS+":27017"); err == nil {
		t.Fatal("target's own member accepted as the source")
	}
}
