// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type restoreAuthorityTest struct {
	fault    string
	consumed bool
	checks   int
	records  []RestoreDispatchReceipt
	intent   RestoreCommandIntent
}

func (a *restoreAuthorityTest) BeforeRestoreCommand(_ context.Context, i RestoreCommandIntent) error {
	if a.consumed || a.fault == "admission" {
		return errRestoreDispatch
	}
	a.consumed, a.intent = true, i
	return nil
}
func (a *restoreAuthorityTest) RevalidateRestoreCommand(_ context.Context, i RestoreCommandIntent) error {
	a.checks++
	if i != a.intent || a.fault == "revalidation" || a.fault == "postdispatch" && a.checks > 1 {
		return errRestoreDispatch
	}
	return nil
}
func (a *restoreAuthorityTest) RecordRestoreCommand(ctx context.Context, r RestoreDispatchReceipt) error {
	if ctx.Err() != nil {
		return errRestoreDispatch
	}
	a.records = append(a.records, r)
	if a.fault == "record" {
		return errRestoreDispatch
	}
	return nil
}

func TestRestoreCommandDocumentsAreFixed(t *testing.T) {
	oid := bson.NewObjectID()
	backup := "ctrldb-" + bson.NewObjectID().Hex()
	raw, name, err := RestoreCommandDocument(oid, 1790000000, RestoreRequest{Kind: "restore", BackupName: backup, OplogSeconds: 1790000500})
	if err != nil || name != "ctrldb-rst-"+oid.Hex() || raw.Lookup("cmd").StringValue() != "restore" || raw.Lookup("restore", "backupName").StringValue() != backup || raw.Lookup("ts").Int64() != 1790000000 {
		t.Fatal("restore document", err)
	}
	if ts, _ := raw.Lookup("restore", "oplogTS").Timestamp(); ts != 1790000500 {
		t.Fatal("pitr boundary")
	}
	base, _, err := RestoreCommandDocument(oid, 1790000000, RestoreRequest{Kind: "restore", BackupName: backup})
	if err != nil || base.Lookup("restore").Document().Lookup("oplogTS").Type != 0 {
		t.Fatal("base restore carries a PITR boundary")
	}
	resync, name, err := RestoreCommandDocument(oid, 1790000000, RestoreRequest{Kind: "resync"})
	if err != nil || name != "" || resync.Lookup("cmd").StringValue() != "resync" {
		t.Fatal("resync document", err)
	}
	for _, bad := range []RestoreRequest{{Kind: "backup"}, {Kind: "resync", BackupName: backup}, {Kind: "resync", OplogSeconds: 1}, {Kind: "restore"}, {Kind: "restore", BackupName: "2026-10-01T00:00:00Z"}, {Kind: "restore", BackupName: backup + "x"}} {
		if _, _, err := RestoreCommandDocument(oid, 1790000000, bad); err == nil {
			t.Fatal("unsupported command rendered", bad)
		}
	}
	intent, _ := intentFor(oid, 1790000000, RestoreRequest{Kind: "restore", BackupName: backup})
	if VerifyRestoreCommandIntent(intent) != nil || sha256Hex(base) != intent.DocumentSHA256 {
		t.Fatal("intent does not verify")
	}
	intent.BackupName = "ctrldb-" + bson.NewObjectID().Hex()
	if VerifyRestoreCommandIntent(intent) == nil {
		t.Fatal("changed intent verified")
	}
}

func intentFor(oid bson.ObjectID, at int64, r RestoreRequest) (RestoreCommandIntent, error) {
	raw, name, err := RestoreCommandDocument(oid, at, r)
	if err != nil {
		return RestoreCommandIntent{}, err
	}
	return RestoreCommandIntent{Kind: r.Kind, CommandID: oid.Hex(), Name: name, BackupName: r.BackupName, OplogSeconds: r.OplogSeconds, DocumentSHA256: sha256Hex(raw), Timestamp: at}, nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestRestoreDispatchSingleAttemptAndAmbiguousOutcome(t *testing.T) {
	_, hello, id, now := heartbeatFixture()
	backup := "ctrldb-" + bson.NewObjectID().Hex()
	for _, fault := range []string{"none", "admission", "revalidation", "conflict", "read failure", "lost reply", "write concern", "cancel after insert", "postdispatch", "changed readback", "record", "stale clock"} {
		t.Run(fault, func(t *testing.T) {
			authority := &restoreAuthorityTest{fault: fault}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			inserts := 0
			var inserted bson.D
			clock := func() time.Time { return now }
			if fault == "stale clock" {
				clock = func() time.Time { return now.Add(time.Hour) }
			}
			command := func(_ context.Context, c bson.D) (bson.Raw, error) {
				switch c[0].Key {
				case "hello":
					return rawBSON(t, hello), nil
				case "find":
					if inserts == 0 {
						if fault == "read failure" {
							return nil, errRestoreDispatch
						}
						if fault == "conflict" {
							return rawBSON(t, commandReply(bson.D{{Key: "cmd", Value: "backup"}})), nil
						}
						return rawBSON(t, commandReply()), nil
					}
					d := inserted
					if fault == "changed readback" {
						d = setField(d, "ts", int64(1))
					}
					return rawBSON(t, commandReply(d)), nil
				case "insert":
					inserts++
					if !authority.consumed || authority.checks != 1 {
						t.Fatal("insert bypassed durable admission")
					}
					wire := rawBSON(t, c)
					values, err := wire.Lookup("documents").Array().Values()
					if err != nil || len(values) != 1 || bson.Unmarshal(values[0].Document(), &inserted) != nil || wire.Lookup("writeConcern", "w").StringValue() != "majority" {
						t.Fatal("invalid command")
					}
					if sha256Hex(rawBSON(t, inserted)) != authority.intent.DocumentSHA256 {
						t.Fatal("command differs from intent")
					}
					if fault == "lost reply" {
						return nil, errRestoreDispatch
					}
					if fault == "cancel after insert" {
						cancel()
					}
					response := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(1)}}
					if fault == "write concern" {
						response = append(response, bson.E{Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}}})
					}
					return rawBSON(t, response), nil
				}
				t.Fatal("unexpected provider command", c[0].Key)
				return nil, nil
			}
			receipt, err := dispatchPBMRestoreCommand(ctx, id, RestoreRequest{Kind: "restore", BackupName: backup, OplogSeconds: uint32(now.Unix())}, authority, command, clock)
			dispatched := fault == "none" || fault == "lost reply" || fault == "write concern" || fault == "cancel after insert" || fault == "postdispatch" || fault == "changed readback" || fault == "record"
			if dispatched != (inserts == 1) || dispatched != receipt.Dispatched || (dispatched && (len(authority.records) != 1 || authority.records[0] != receipt)) {
				t.Fatal("dispatch identity or partial outcome lost", inserts, receipt)
			}
			if (err == nil) != (fault == "none") || (fault == "none" && (!receipt.Acknowledged || !receipt.ReadbackVerified || VerifyRestoreCommandIntent(receipt.Intent) != nil)) {
				t.Fatal("outcome", fault, err, receipt)
			}
		})
	}
}
