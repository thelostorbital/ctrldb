// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"go.mongodb.org/mongo-driver/v2/bson"
	"strings"
	"testing"
	"time"
)

func testBackupReceipt(p PBMBackupPermit) hostmongo.BackupDispatchReceipt {
	oid := bson.NewObjectID()
	at := p.ObservedAt.Unix()
	name := "ctrldb-" + oid.Hex()
	raw, _ := bson.Marshal(bson.D{{Key: "_id", Value: oid}, {Key: "cmd", Value: "backup"}, {Key: "backup", Value: bson.D{{Key: "type", Value: "logical"}, {Key: "base", Value: false}, {Key: "name", Value: name}, {Key: "compression", Value: "s2"}, {Key: "numParallelColls", Value: int32(1)}}}, {Key: "ts", Value: at}})
	sum := sha256.Sum256(raw)
	return hostmongo.BackupDispatchReceipt{Intent: hostmongo.BackupCommandIntent{Backup: hostmongo.BackupIdentity{Name: name, OperationID: oid.Hex()}, DocumentSHA256: hex.EncodeToString(sum[:]), ConfigurationSHA256: p.Request.ConfigurationSHA256, Timestamp: at}, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
}
func TestBackupReceiptRetainsPartialOutcomeAndRejectsFalseSuccess(t *testing.T) {
	input, _, pub, key := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64), Project: "example-project", Zone: "us-central1-a", InstanceID: "123456789", ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256(), ExpiresAt: now.Add(time.Minute)}, StorageConfigID: strings.Repeat("1", 24), StorageDocumentSHA256: strings.Repeat("c", 64), StorageEpoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ProtectionSHA256: strings.Repeat("d", 64), BudgetSHA256: strings.Repeat("e", 64), ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
	document, _ := json.Marshal(p)
	permit, err := VerifyPBMBackupPermit(pub, document, ed25519.Sign(key, document), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"success", "empty failure", "lost reply", "ack only", "postcheck failure", "empty success", "false success", "impossible ack", "impossible readback", "hash", "name", "config", "future", "before permit", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			r := testBackupReceipt(p)
			success := true
			valid := false
			switch fault {
			case "success":
				valid = true
			case "empty failure":
				r = hostmongo.BackupDispatchReceipt{}
				success = false
				valid = true
			case "lost reply":
				r.Acknowledged = false
				r.ReadbackVerified = false
				success = false
				valid = true
			case "ack only":
				r.ReadbackVerified = false
				success = false
				valid = true
			case "postcheck failure":
				success = false
				valid = true
			case "empty success":
				r = hostmongo.BackupDispatchReceipt{}
			case "false success":
				r.ReadbackVerified = false
			case "impossible ack":
				r.Dispatched = false
				success = false
			case "impossible readback":
				r.Acknowledged = false
				success = false
			case "hash":
				r.Intent.DocumentSHA256 = strings.Repeat("0", 64)
			case "name":
				r.Intent.Backup.Name = "foreign"
			case "config":
				r.Intent.ConfigurationSHA256 = strings.Repeat("0", 64)
			case "future":
				q := p
				q.ObservedAt = now.Add(10 * time.Second)
				r = testBackupReceipt(q)
			case "before permit":
				q := p
				q.ObservedAt = now.Add(-time.Second)
				r = testBackupReceipt(q)
			}
			raw, _ := json.Marshal(r)
			if fault == "unknown" {
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			}
			if fault == "duplicate" {
				raw = append([]byte(`{"dispatched":true,`), raw[1:]...)
			}
			if (permit.ValidateBackupReceipt(raw, desired, success, now.Add(time.Second)) == nil) != valid {
				t.Fatal("incorrect receipt decision", fault)
			}
		})
	}
}
