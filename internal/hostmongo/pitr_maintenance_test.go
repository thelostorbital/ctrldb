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

type pitrMaintenanceJournal struct {
	fault           string
	intent          PBMPITRMaintenanceIntent
	checks, records int
}

func (j *pitrMaintenanceJournal) BeforePBMPITRMaintenance(_ context.Context, i PBMPITRMaintenanceIntent) error {
	j.intent = i
	if j.fault == "before" {
		return errors.New("refused")
	}
	return nil
}
func (j *pitrMaintenanceJournal) RevalidatePBMPITRMaintenance(_ context.Context, i PBMPITRMaintenanceIntent) error {
	j.checks++
	if i != j.intent || j.fault == "revalidate" || (j.fault == "after" && j.checks > 1) {
		return errors.New("lost authority")
	}
	return nil
}
func (j *pitrMaintenanceJournal) RecordPBMPITRMaintenance(_ context.Context, i PBMPITRMaintenanceIntent, out PBMPITRMaintenanceState) error {
	j.records++
	if i != j.intent || out.Enabled != i.Enabled || out.Storage.DocumentSHA256 != i.DocumentSHA256 || j.fault == "record" {
		return errors.New("record refused")
	}
	return nil
}

func TestPBMPITRMaintenanceSingleConditionalAttempt(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, fault := range []string{"", "before", "revalidate", "indexes", "drift", "extra config", "lost reply", "no match", "no modification", "write concern", "after", "readback", "record", "cancel"} {
			t.Run(map[bool]string{false: "pause", true: "resume"}[enabled]+"/"+fault, func(t *testing.T) {
				desired, base := storageFixture(t)
				_, hello, id, _ := heartbeatFixture()
				now := time.Now().UTC()
				hello = setField(hello, "localTime", now)
				hello = setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: uint32(now.Unix()), I: 2}}})
				current := rawBSON(t, base)
				if enabled {
					var err error
					current, err = changePBMPITRFields(current, false, Timestamp{}, false)
					if err != nil {
						t.Fatal(err)
					}
					if bson.Unmarshal(current, &base) != nil {
						t.Fatal("fixture decode")
					}
				}
				projection, err := maintenancePBMProjection(desired, !enabled)
				if err != nil {
					t.Fatal(err)
				}
				before, err := parsePBMStorageExpected(rawBSON(t, storageReply(base)), rawBSON(t, hello), id, desired, projection, now)
				if err != nil {
					t.Fatal(err)
				}
				previous := PBMPITRMaintenanceState{before, !enabled}
				primary, profile := storageIndexFixture()
				journal := &pitrMaintenanceJournal{fault: fault}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				mutations := 0
				command := func(ctx context.Context, c bson.D) (bson.Raw, error) {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					switch c[0].Key {
					case "hello":
						return rawBSON(t, hello), nil
					case "listIndexes":
						if fault == "indexes" {
							return rawBSON(t, storageReply(primary)), nil
						}
						return rawBSON(t, storageReply(primary, profile)), nil
					case "find":
						var doc bson.D
						if bson.Unmarshal(current, &doc) != nil {
							t.Fatal("fixture decode")
						}
						if (fault == "drift" && mutations == 0) || (fault == "readback" && mutations == 1) {
							doc = setField(doc, "_id", bson.NewObjectID())
						}
						if fault == "extra config" {
							return rawBSON(t, storageReply(doc, doc)), nil
						}
						return rawBSON(t, storageReply(doc)), nil
					case "update":
						mutations++
						if journal.intent.DocumentSHA256 == "" || journal.checks != 1 {
							t.Fatal("mutation without persisted intent/current authority")
						}
						wire := rawBSON(t, c)
						if !textIs(wire.Lookup("update"), "pbmConfig") || !textIs(wire.Lookup("writeConcern", "w"), "majority") || !integer(wire.Lookup("writeConcern", "wtimeout"), 5000) {
							t.Fatal("wrong target or concern")
						}
						updates, e := wire.Lookup("updates").Array().Values()
						if e != nil || len(updates) != 1 {
							t.Fatal("not a single update")
						}
						update := updates[0].Document()
						if !boolean(update.Lookup("upsert"), false) || !boolean(update.Lookup("multi"), false) || !textIs(update.Lookup("collation", "locale"), "simple") {
							t.Fatal("broad or creating update")
						}
						q := update.Lookup("q").Document()
						if q.Lookup("_id").ObjectID() != current.Lookup("_id").ObjectID() {
							t.Fatal("wrong document identity")
						}
						checks, e := q.Lookup("$expr", "$and").Array().Values()
						if e != nil || len(checks) < 2 {
							t.Fatal("missing conditional match/type constraints")
						}
						match, e := checks[0].Document().Lookup("$eq").Array().Values()
						if e != nil || len(match) != 2 || !textIs(match[0], "$$ROOT") || !samePBMDocument(match[1].Document().Lookup("$literal").Document(), current) {
							t.Fatal("not the complete original document")
						}
						changes := update.Lookup("u", "$set").Document()
						fields, e := changes.Elements()
						if e != nil || len(fields) != 2 || !boolean(changes.Lookup("pitr.enabled"), enabled) {
							t.Fatal("unexpected changed settings")
						}
						epoch, ok := timestamp(changes.Lookup("epoch"))
						if !ok || epoch != journal.intent.Epoch || !epoch.after(previous.Storage.Epoch) {
							t.Fatal("epoch not advanced")
						}
						if fault == "no match" {
							return rawBSON(t, bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: 0}, {Key: "nModified", Value: 0}}), nil
						}
						current, e = changePBMPITRFields(current, enabled, epoch, true)
						if e != nil {
							t.Fatal(e)
						}
						if fault == "lost reply" {
							return nil, errors.New("synthetic uncertain reply")
						}
						reply := bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: 1}, {Key: "nModified", Value: 1}}
						if fault == "no modification" {
							reply = setField(reply, "nModified", 0)
						}
						if fault == "write concern" {
							reply = append(reply, bson.E{Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}}})
						}
						if fault == "cancel" {
							cancel()
						}
						return rawBSON(t, reply), nil
					default:
						t.Fatal("unexpected command", c[0].Key)
					}
					return nil, errors.New("unexpected")
				}
				out, err := setPBMPITRForMaintenance(ctx, id, desired, previous, enabled, journal, command)
				if fault == "" {
					if err != nil || mutations != 1 || journal.records != 1 || out.Enabled != enabled || out.Storage.Epoch != journal.intent.Epoch {
						t.Fatalf("transition not verified: %v mutations=%d checks=%d records=%d", err, mutations, journal.checks, journal.records)
					}
					if out.Storage.ConfigurationSHA256 != desired.SHA256() {
						t.Fatal("lost original configuration binding")
					}
					var stored bson.D
					if bson.Unmarshal(current, &stored) != nil {
						t.Fatal("fixture decode")
					}
					_, normalErr := parsePBMStorage(rawBSON(t, storageReply(stored)), rawBSON(t, hello), id, desired, time.Now().UTC())
					if (normalErr == nil) != enabled {
						t.Fatal("ordinary observer admitted paused state or rejected resumed state")
					}
				} else {
					if err == nil || out != (PBMPITRMaintenanceState{}) {
						t.Fatal("failure returned successful transition")
					}
					if fault != "record" && journal.records != 0 {
						t.Fatal("unverified mutation recorded")
					}
					if (fault == "before" || fault == "revalidate" || fault == "indexes" || fault == "drift" || fault == "extra config") && mutations != 0 {
						t.Fatal("refusal mutated")
					}
				}
				if mutations > 1 {
					t.Fatal("mutation retried")
				}
			})
		}
	}
}

func TestPBMPITRMaintenanceRejectsInvalidAdmissionWithoutCommands(t *testing.T) {
	desired, base := storageFixture(t)
	_, hello, id, now := heartbeatFixture()
	snapshot, err := parsePBMStorage(rawBSON(t, storageReply(base)), rawBSON(t, hello), id, desired, now)
	if err != nil {
		t.Fatal(err)
	}
	previous := PBMPITRMaintenanceState{snapshot, true}
	for _, fault := range []string{"nil context", "cancelled", "identity", "authority", "same state", "configuration"} {
		t.Run(fault, func(t *testing.T) {
			ctx := context.Background()
			target, identity, configuration := false, id, desired
			var authority PBMPITRMaintenanceAuthority = &pitrMaintenanceJournal{}
			switch fault {
			case "nil context":
				ctx = nil
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "identity":
				identity = Identity{}
			case "authority":
				authority = nil
			case "same state":
				target = true
			case "configuration":
				configuration = host.PBMStorageConfiguration{}
			}
			calls := 0
			out, err := setPBMPITRForMaintenance(ctx, identity, configuration, previous, target, authority, func(context.Context, bson.D) (bson.Raw, error) { calls++; return nil, errors.New("unexpected") })
			if err == nil || out != (PBMPITRMaintenanceState{}) || calls != 0 {
				t.Fatal("invalid admission performed I/O")
			}
		})
	}
}

func TestPBMPITRMaintenanceAcknowledgementRejectsAmbiguity(t *testing.T) {
	valid := bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: 1}, {Key: "nModified", Value: 1}}
	if !acknowledgedPBMPITRMaintenance(rawBSON(t, valid)) {
		t.Fatal("valid response refused")
	}
	for _, bad := range []bson.D{
		setField(valid, "n", 0), setField(valid, "n", 2), setField(valid, "nModified", 0), setField(valid, "nModified", 2),
		appendCopy(valid, bson.E{Key: "nModified", Value: 1}),
		appendCopy(valid, bson.E{Key: "upserted", Value: bson.A{}}),
		appendCopy(valid, bson.E{Key: "writeErrors", Value: bson.A{}}),
		appendCopy(valid, bson.E{Key: "writeConcernError", Value: nil}),
		appendCopy(valid, bson.E{Key: "electionId", Value: "wrong"}),
	} {
		if acknowledgedPBMPITRMaintenance(rawBSON(t, bad)) {
			t.Fatal("ambiguous response accepted")
		}
	}
}

func TestPBMPITRMaintenancePinsNumericTypes(t *testing.T) {
	_, doc := storageFixture(t)
	checks := appendPBMNumericTypes(nil, rawBSON(t, doc), "")
	expected := map[string]string{
		"$storage.gcs.chunkSize":                  "int",
		"$storage.gcs.retryer.backoffInitial":     "long",
		"$storage.gcs.retryer.backoffMax":         "long",
		"$storage.gcs.retryer.backoffMultiplier":  "double",
		"$storage.gcs.retryer.maxAttempts":        "int",
		"$storage.gcs.retryer.chunkRetryDeadline": "long",
		"$pitr.oplogSpanMin":                      "double",
		"$backup.oplogSpanMin":                    "double",
		"$backup.numParallelCollections":          "int",
		"$backup.numParallelFiles":                "int",
	}
	for _, check := range checks {
		operands, err := rawBSON(t, check).Lookup("$eq").Array().Values()
		if err != nil || len(operands) != 2 {
			t.Fatal("invalid type comparison")
		}
		path := operands[0].Document().Lookup("$type").StringValue()
		kind := operands[1].StringValue()
		if expected[path] != kind {
			t.Fatal("unexpected or duplicate type constraint", path, kind)
		}
		delete(expected, path)
	}
	if len(expected) != 0 {
		t.Fatal("unconstrained numeric fields", expected)
	}
}
