// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func restoreMetaReply(docs ...bson.D) bson.D {
	items := bson.A{}
	for _, d := range docs {
		items = append(items, d)
	}
	return bson.D{{Key: "ok", Value: float64(1)}, {Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: items}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.pbmRestores"}}}}
}

func TestRestoreProgressReportsOnlyTheDispatchedRestore(t *testing.T) {
	_, hello, id, now := heartbeatFixture()
	backup := "ctrldb-" + bson.NewObjectID().Hex()
	pitr := uint32(now.Unix() - 60)
	intent, err := intentFor(bson.NewObjectID(), now.Unix()-120, RestoreRequest{Kind: "restore", BackupName: backup, OplogSeconds: pitr})
	if err != nil {
		t.Fatal(err)
	}
	meta := func(status string) bson.D {
		return bson.D{{Key: "_id", Value: bson.NewObjectID()}, {Key: "name", Value: intent.Name}, {Key: "opid", Value: intent.CommandID}, {Key: "backup", Value: backup}, {Key: "status", Value: status},
			{Key: "pitr", Value: int64(pitr)}, {Key: "start_ts", Value: now.Unix() - 100}, {Key: "last_transition_ts", Value: now.Unix() - 10}, {Key: "type", Value: "logical"},
			{Key: "replsets", Value: bson.A{bson.D{{Key: "name", Value: id.ReplicaSet}, {Key: "status", Value: status}}}}}
	}
	clock := func() time.Time { return now }
	run := func(reply bson.D) (RestoreProgress, error) {
		return observePBMRestore(context.Background(), id, intent, func(_ context.Context, c bson.D) (bson.Raw, error) {
			if c[0].Key == "hello" {
				return rawBSON(t, hello), nil
			}
			if c[0].Key != "find" || c[0].Value != "pbmRestores" {
				t.Fatal("unexpected command", c[0])
			}
			return rawBSON(t, reply), nil
		}, clock)
	}
	if got, err := run(restoreMetaReply()); err != nil || got.Found || got.Terminal {
		t.Fatal("pending restore", got, err)
	}
	if got, err := run(restoreMetaReply(meta("running"))); err != nil || !got.Found || got.Terminal || got.Failed {
		t.Fatal("running restore", got, err)
	}
	if got, err := run(restoreMetaReply(meta("done"))); err != nil || !got.Terminal || got.Failed || got.PITR != int64(pitr) || got.Backup != backup || !got.StartedAt.Equal(time.Unix(now.Unix()-100, 0).UTC()) {
		t.Fatal("done restore", got, err)
	}
	if got, err := run(restoreMetaReply(append(meta("error"), bson.E{Key: "error", Value: "private diagnostic"}))); err != nil || !got.Terminal || !got.Failed || got.Reason != "private diagnostic" {
		t.Fatal("failed restore", got, err)
	}
	failed := setField(meta("error"), "replsets", bson.A{bson.D{{Key: "name", Value: id.ReplicaSet}, {Key: "status", Value: "error"},
		{Key: "error", Value: "failed to ensure snapshot file ctrldb-6b1f/rs0/metadata.json: gs://bucket-1/r1 pbm@host.example:27017 \"x\""}}})
	if got, err := run(restoreMetaReply(failed)); err != nil || !got.Failed || got.Reason != "failed to ensure snapshot file" {
		t.Fatal("replica set failure reason", got, err)
	}
	if got, err := run(restoreMetaReply(append(meta("running"), bson.E{Key: "error", Value: ""}))); err != nil || got.Failed || got.Reason != "" {
		t.Fatal("empty error", got, err)
	}
	for name, reply := range map[string]bson.D{
		"two":            restoreMetaReply(meta("running"), meta("running")),
		"foreign opid":   restoreMetaReply(setField(meta("running"), "opid", bson.NewObjectID().Hex())),
		"foreign backup": restoreMetaReply(setField(meta("running"), "backup", "ctrldb-"+bson.NewObjectID().Hex())),
		"other pitr":     restoreMetaReply(setField(meta("running"), "pitr", int64(pitr+1))),
		"physical":       restoreMetaReply(setField(meta("running"), "type", "physical")),
		"unknown status": restoreMetaReply(meta("paused")),
		"unknown field":  restoreMetaReply(append(meta("running"), bson.E{Key: "x", Value: 1})),
		"foreign rs":     restoreMetaReply(setField(meta("running"), "replsets", bson.A{bson.D{{Key: "name", Value: "other"}, {Key: "status", Value: "running"}}})),
		"done with err":  restoreMetaReply(append(meta("done"), bson.E{Key: "error", Value: "x"})),
		"done rs err":    restoreMetaReply(setField(meta("done"), "replsets", bson.A{bson.D{{Key: "name", Value: id.ReplicaSet}, {Key: "status", Value: "done"}, {Key: "error", Value: "x"}}})),
		"rs err type":    restoreMetaReply(setField(meta("error"), "replsets", bson.A{bson.D{{Key: "name", Value: id.ReplicaSet}, {Key: "status", Value: "error"}, {Key: "error", Value: 1}}})),
		"done no pitr":   restoreMetaReply(setField(meta("done"), "pitr", int64(0))),
		"future":         restoreMetaReply(setField(meta("running"), "start_ts", now.Unix()+3600)),
		"wrong ns":       setField(restoreMetaReply(), "cursor", bson.D{{Key: "firstBatch", Value: bson.A{}}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.pbmBackups"}}),
	} {
		if got, err := run(reply); err == nil {
			t.Fatal("inconsistent restore metadata accepted", name, got)
		}
	}
}

func TestRestoreReasonKeepsOnlyPlainWords(t *testing.T) {
	for in, want := range map[string]string{
		"": "",
		"backup wasn't successful: status: error, error: x":    "backup wasn't successful: status: error, error: x",
		"get backup storage: dial 10.0.0.1:443: timeout":       "get backup storage: dial timeout",
		"user admin@example.com /var/lib/x token=abc 'quoted'": "user",
		"restore stuck, last beat ts: 1797217580":              "restore stuck, last beat ts:",
	} {
		if got := restoreReason(in); got != want {
			t.Fatalf("restoreReason(%q) = %q, want %q", in, got, want)
		}
	}
	long := restoreReason(strings.Repeat("word ", 100))
	if len(long) > 200 || long == "" {
		t.Fatal("reason not capped", len(long))
	}
}
