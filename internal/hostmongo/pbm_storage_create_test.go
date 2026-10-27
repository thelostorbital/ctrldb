// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type storageWriteJournal struct {
	fault           string
	intent          PBMStorageWriteIntent
	checks, records int
}

func (j *storageWriteJournal) BeforePBMStorageInsert(_ context.Context, intent PBMStorageWriteIntent) error {
	j.intent = intent
	if j.fault == "before" {
		return errors.New("refused")
	}
	return nil
}
func (j *storageWriteJournal) RevalidatePBMStorageInsert(_ context.Context, intent PBMStorageWriteIntent) error {
	j.checks++
	if intent != j.intent || j.fault == "revalidate" || (j.fault == "after" && j.checks > 1) {
		return errors.New("lost authority")
	}
	return nil
}
func (j *storageWriteJournal) RecordPBMStorageInsert(_ context.Context, intent PBMStorageWriteIntent, result PBMStorageSnapshot) error {
	j.records++
	if j.fault == "record" || intent != j.intent || result.ConfigID != intent.ConfigID {
		return errors.New("not persisted")
	}
	return nil
}

func TestPBMStorageCreateSingleAttemptAndEvidence(t *testing.T) {
	for _, fault := range []string{"", "before", "revalidate", "indexes", "existing", "lost_reply", "write_concern", "write_error", "count", "after", "readback", "record"} {
		t.Run(fault, func(t *testing.T) {
			desired, prior := storageFixture(t)
			_, hello, id, _ := heartbeatFixture()
			now := time.Now().UTC()
			hello = setField(hello, "localTime", now)
			hello = setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: uint32(now.Unix()), I: 2}}})
			primary, profile := storageIndexFixture()
			journal := &storageWriteJournal{fault: fault}
			inserts := 0
			var stored bson.D
			command := func(ctx context.Context, cmd bson.D) (bson.Raw, error) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				switch cmd[0].Key {
				case "hello":
					return rawBSON(t, hello), nil
				case "listIndexes":
					if fault == "indexes" {
						return rawBSON(t, storageReply(primary)), nil
					}
					return rawBSON(t, storageReply(primary, profile)), nil
				case "find":
					if fault == "existing" {
						return rawBSON(t, storageReply(prior)), nil
					}
					if stored == nil {
						return rawBSON(t, storageReply()), nil
					}
					if fault == "readback" {
						stored = setField(stored, "_id", bson.NewObjectID())
					}
					return rawBSON(t, storageReply(stored)), nil
				case "insert":
					inserts++
					if journal.intent.ConfigID == "" || journal.checks != 1 {
						t.Fatal("write without durable admission/current authority")
					}
					wire := rawBSON(t, cmd)
					concern := wire.Lookup("writeConcern").Document()
					if !textIs(concern.Lookup("w"), "majority") || !integer(concern.Lookup("wtimeout"), 5000) || !boolean(wire.Lookup("ordered"), true) {
						t.Fatal("write concern changed")
					}
					documents, err := wire.Lookup("documents").Array().Values()
					if err != nil || len(documents) != 1 {
						t.Fatal("not one insert")
					}
					if err := bson.Unmarshal(documents[0].Document(), &stored); err != nil {
						t.Fatal(err)
					}
					if fault == "lost_reply" {
						return nil, errors.New("synthetic uncertain response")
					}
					reply := bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: int32(1)}}
					if fault == "write_concern" {
						reply = append(reply, bson.E{Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}}})
					}
					if fault == "write_error" {
						reply = append(reply, bson.E{Key: "writeErrors", Value: bson.A{bson.D{{Key: "code", Value: 11000}}}})
					}
					if fault == "count" {
						reply = setField(reply, "n", int32(0))
					}
					return rawBSON(t, reply), nil
				default:
					t.Fatal("unexpected command", cmd[0].Key)
					return nil, errors.New("unexpected")
				}
			}
			got, err := createPBMStorage(context.Background(), id, desired, journal, command)
			if inserts > 1 {
				t.Fatal("mutation retried")
			}
			if fault != "" {
				if !errors.Is(err, errStorageObservation) || err.Error() != errStorageObservation.Error() {
					t.Fatal("failure changed public error or exposed provider output")
				}
				expected := map[string]string{"before": "database-admission", "revalidate": "database-revalidate-before", "indexes": "database-indexes-before", "existing": "database-empty", "lost_reply": "database-insert", "write_concern": "database-insert", "write_error": "database-insert", "count": "database-insert", "after": "database-revalidate-after", "readback": "database-verify", "record": "database-record"}
				if stage := PBMStorageFailureStage(err); stage != expected[fault] {
					t.Fatalf("failure stage %q, want %q", stage, expected[fault])
				}
			}
			if fault == "" {
				if err != nil || inserts != 1 || journal.records != 1 || got.DocumentSHA256 != journal.intent.DocumentSHA256 {
					t.Fatal("original insert not verified", err)
				}
			} else {
				if err == nil || got != (PBMStorageSnapshot{}) {
					t.Fatal("failure returned successful evidence")
				}
				if (fault == "before" || fault == "revalidate" || fault == "indexes" || fault == "existing") && inserts != 0 {
					t.Fatal("refusal dispatched a mutation")
				}
				if fault != "record" && journal.records != 0 {
					t.Fatal("failed insert recorded as successful")
				}
			}
		})
	}
}

func TestPBMStorageCreateRequiresAuthorityBeforeConnecting(t *testing.T) {
	got, err := CreatePBMStorage(context.Background(), Identity{}, nil, host.Secret{}, host.PBMStorageConfiguration{}, nil)
	if err == nil || got != (PBMStorageSnapshot{}) {
		t.Fatal("unguarded write accepted")
	}
}

func TestPBMInsertAcknowledgementMetadata(t *testing.T) {
	valid := bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: int32(1)}, {Key: "electionId", Value: bson.NewObjectID()}, {Key: "opTime", Value: bson.D{{Key: "ts", Value: bson.Timestamp{T: 100, I: 1}}, {Key: "t", Value: int64(1)}}}}
	if !acknowledgedPBMInsert(rawBSON(t, valid)) {
		t.Fatal("replica-set acknowledgement rejected")
	}
	for _, invalid := range []bson.D{
		setField(valid, "electionId", "wrong"),
		setField(valid, "opTime", bson.D{{Key: "ts", Value: bson.Timestamp{T: 100, I: 1}}, {Key: "t", Value: int64(-1)}}),
		appendCopy(valid, bson.E{Key: "n", Value: int32(1)}),
		appendCopy(valid, bson.E{Key: "writeConcernError", Value: nil}),
	} {
		if acknowledgedPBMInsert(rawBSON(t, invalid)) {
			t.Fatal("ambiguous write acknowledgement accepted")
		}
	}
}
