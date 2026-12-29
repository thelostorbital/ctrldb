// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"go.mongodb.org/mongo-driver/v2/bson"
	"testing"
)

type backupAuthorityTest struct {
	fault    string
	consumed bool
	checks   int
	records  []BackupDispatchReceipt
	intent   BackupCommandIntent
}

func (a *backupAuthorityTest) BeforeBackupCommand(_ context.Context, i BackupCommandIntent) error {
	if a.consumed || a.fault == "admission" {
		return errBackupDispatch
	}
	a.consumed = true
	a.intent = i
	return nil
}
func (a *backupAuthorityTest) RevalidateBackupCommand(_ context.Context, i BackupCommandIntent) error {
	a.checks++
	if i != a.intent || a.fault == "revalidation" || a.fault == "postdispatch" && a.checks > 1 {
		return errBackupDispatch
	}
	return nil
}
func (a *backupAuthorityTest) RecordBackupCommand(ctx context.Context, r BackupDispatchReceipt) error {
	if ctx.Err() != nil {
		return errBackupDispatch
	}
	a.records = append(a.records, r)
	if a.fault == "record" {
		return errBackupDispatch
	}
	return nil
}
func commandReply(docs ...bson.D) bson.D {
	return changeStorageField(storageReply(docs...), []string{"cursor", "ns"}, "admin.pbmCmd")
}
func TestBackupDispatchSingleAttemptAndAmbiguousOutcome(t *testing.T) {
	desired, _, _, hello, id, _ := backupFixture(t)
	for _, fault := range []string{"none", "admission", "revalidation", "conflict", "backup exists", "read failure", "lost reply", "write concern", "cancel after insert", "postdispatch", "changed readback", "record"} {
		t.Run(fault, func(t *testing.T) {
			authority := &backupAuthorityTest{fault: fault}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			inserts, reads := 0, 0
			var inserted bson.D
			command := func(_ context.Context, c bson.D) (bson.Raw, error) {
				switch c[0].Key {
				case "hello":
					return rawBSON(t, hello), nil
				case "find":
					reads++
					if c[0].Value == "pbmBackups" {
						if fault == "backup exists" {
							return rawBSON(t, backupReply(bson.D{{Key: "name", Value: authority.intent.Backup.Name}})), nil
						}
						return rawBSON(t, backupReply()), nil
					}
					if inserts == 0 {
						if fault == "read failure" {
							return nil, errBackupDispatch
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
					if wire.Lookup("insert").StringValue() != "pbmCmd" || wire.Lookup("writeConcern", "w").StringValue() != "majority" {
						t.Fatal("unsafe insert")
					}
					values, err := wire.Lookup("documents").Array().Values()
					if err != nil || len(values) != 1 || bson.Unmarshal(values[0].Document(), &inserted) != nil {
						t.Fatal("invalid command document")
					}
					d := rawBSON(t, inserted)
					if d.Lookup("cmd").StringValue() != "backup" || d.Lookup("backup", "type").StringValue() != "logical" || d.Lookup("backup", "compression").StringValue() != "s2" || d.Lookup("backup", "numParallelColls").Int32() != 1 || d.Lookup("_id").ObjectID().Hex() != authority.intent.Backup.OperationID || d.Lookup("backup", "name").StringValue() != authority.intent.Backup.Name {
						t.Fatal("command differs from intent")
					}
					if fault == "lost reply" {
						return nil, errBackupDispatch
					}
					if fault == "cancel after insert" {
						cancel()
					}
					response := bson.D{{Key: "ok", Value: float64(1)}, {Key: "n", Value: int32(1)}}
					if fault == "write concern" {
						response = append(response, bson.E{Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}}})
					}
					return rawBSON(t, response), nil
				default:
					t.Fatal("unexpected provider command", c[0].Key)
				}
				return nil, errBackupDispatch
			}
			receipt, err := dispatchPBMBackup(ctx, id, desired, authority, command)
			dispatched := fault != "admission" && fault != "revalidation" && fault != "conflict" && fault != "backup exists" && fault != "read failure"
			if dispatched {
				if inserts != 1 || !receipt.Dispatched || len(authority.records) != 1 || authority.records[0] != receipt {
					t.Fatal("dispatch identity or partial outcome lost")
				}
			} else if inserts != 0 || receipt.Dispatched || len(authority.records) != 0 {
				t.Fatal("rejection dispatched")
			}
			if fault == "none" {
				if err != nil || !receipt.Acknowledged || !receipt.ReadbackVerified || reads != 3 {
					t.Fatal("valid dispatch failed", err)
				}
			} else if err != errBackupDispatch {
				t.Fatal("failure reported success", fault)
			}
			if fault == "lost reply" && (receipt.Acknowledged || receipt.ReadbackVerified) {
				t.Fatal("ambiguous reply claimed success")
			}
			if fault == "cancel after insert" && (!receipt.Acknowledged || receipt.ReadbackVerified) {
				t.Fatal("cancellation lost acknowledgement or claimed readback")
			}
			before := inserts
			if _, err := dispatchPBMBackup(context.Background(), id, desired, authority, command); err == nil || inserts != before {
				t.Fatal("reused admission repeated backup")
			}
		})
	}
}
