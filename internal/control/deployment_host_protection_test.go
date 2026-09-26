// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type protectionGateFixture struct {
	*hostAdmissionGate
	a                             *deploymentHostAdmission
	fault                         string
	issued, revalidated, verified int
}

func (g *protectionGateFixture) IssueHostProtection(_ context.Context, kind string, r hostoperation.Request, claim, container string, e OwnershipEvidence) ([]byte, error) {
	g.issued++
	if g.fault == "denied" {
		return nil, errors.New("protection unavailable")
	}
	now := g.a.clock().UTC()
	until := now.Add(20 * time.Second)
	if g.fault == "expired" {
		until = now.Add(-time.Second)
	}
	if g.fault == "foreign-claim" {
		claim = strings.Repeat("0", 64)
	}
	if e.SHA256() == "" {
		return nil, errors.New("no owner")
	}
	if kind == "escrow" {
		desired, err := host.RenderProvisionedEscrow(g.a.input.Configuration())
		if err != nil {
			return nil, err
		}
		return json.Marshal(hostoperation.EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: "123456789", ObservedAt: now, ValidUntil: until})
	}
	desired, err := host.RenderProvisionedPBMStorage(g.a.input.Configuration())
	if err != nil {
		return nil, err
	}
	if kind == "backup" {
		o := g.a.storageReceipt.Observed
		if g.fault == "foreign-storage" {
			o.ConfigID = strings.Repeat("2", 24)
		}
		return json.Marshal(hostoperation.PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: r.ExpiresAt}, StorageConfigID: o.ConfigID, StorageDocumentSHA256: o.DocumentSHA256, StorageEpoch: o.Epoch, ProtectionSHA256: strings.Repeat("e", 64), BudgetSHA256: strings.Repeat("f", 64), ObservedAt: now, ValidUntil: until})
	}
	return json.Marshal(hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: r.ExpiresAt}, ProtectionSHA256: strings.Repeat("e", 64), ObservedAt: now, ValidUntil: until})
}
func (g *protectionGateFixture) RevalidateHostProtection(_ context.Context, _ string, _ hostoperation.Request, e OwnershipEvidence, document []byte) error {
	g.revalidated++
	if e.SHA256() == "" || g.fault == "revoked" {
		return errors.New("revoked")
	}
	document[0] ^= 1
	return nil
}
func (g *protectionGateFixture) VerifyHostProtectionResult(_ context.Context, _ string, _ hostoperation.Request, e OwnershipEvidence, document, receipt []byte) error {
	g.verified++
	if e.SHA256() == "" || g.fault == "provider-failed" {
		return errors.New("independent provider verification failed")
	}
	document[0] ^= 1
	receipt[0] ^= 1
	return nil
}
func protectionAdmissionFixture(t *testing.T) (*deploymentHostAdmission, *protectionGateFixture) {
	t.Helper()
	a, _, base, clock := admittedDeployment(t)
	g := &protectionGateFixture{hostAdmissionGate: base, a: a}
	a.gate = g
	if err := a.ObserveHostFrame(context.Background(), milestoneFrame(t, "initialized", initializationReport(t, a, clock))); err != nil {
		t.Fatal(err)
	}
	if err := a.ObserveHostFrame(context.Background(), readyFrame(t, a.claim)); err != nil {
		t.Fatal(err)
	}
	return a, g
}
func protectionResultFixture(t *testing.T, a *deploymentHostAdmission, kind string, success bool) hostoperation.ControllerFrame {
	t.Helper()
	now := a.clock().UTC()
	var receipt any
	if kind == "escrow" {
		var p hostoperation.EscrowProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		desired, err := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil {
			t.Fatal(err)
		}
		r := hostoperation.EscrowWriteReceipt{Schema: "HostEscrowWriteV1", ClaimSHA256: a.claim, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: p.ProtectionSHA256, StartedAt: now, Versions: []hostoperation.EscrowVersionWrite{}, Complete: success}
		for _, target := range desired.Secrets() {
			parts := strings.Split(target.Name, "/")
			r.Versions = append(r.Versions, hostoperation.EscrowVersionWrite{Key: target.Key, Version: "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`})
			if !success {
				break
			}
		}
		receipt = r
	} else if kind == "storage" {
		var p hostoperation.PBMStorageProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		epoch := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
		i := hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("a", 64), ManifestSHA256: p.Request.ManifestSHA256, ConfigurationSHA256: p.Request.ConfigurationSHA256, Epoch: epoch}
		o := hostmongo.PBMStorageSnapshot{ConfigID: i.ConfigID, DocumentSHA256: i.DocumentSHA256, ManifestSHA256: i.ManifestSHA256, ConfigurationSHA256: i.ConfigurationSHA256, Epoch: epoch, ClusterTime: epoch, ObservedAt: now}
		receipt = hostoperation.PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: a.claim, ContainerID: a.container, ProtectionSHA256: p.ProtectionSHA256, Intent: i, Observed: o}
	}
	if kind == "backup" {
		var p hostoperation.PBMBackupPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		oid := bson.NewObjectID()
		at := now.Unix()
		name := "ctrldb-" + oid.Hex()
		raw, _ := bson.Marshal(bson.D{{Key: "_id", Value: oid}, {Key: "cmd", Value: "backup"}, {Key: "backup", Value: bson.D{{Key: "type", Value: "logical"}, {Key: "base", Value: false}, {Key: "name", Value: name}, {Key: "compression", Value: "s2"}, {Key: "numParallelColls", Value: int32(1)}}}, {Key: "ts", Value: at}})
		sum := sha256.Sum256(raw)
		receipt = hostmongo.BackupDispatchReceipt{Intent: hostmongo.BackupCommandIntent{Backup: hostmongo.BackupIdentity{Name: name, OperationID: oid.Hex()}, DocumentSHA256: hex.EncodeToString(sum[:]), ConfigurationSHA256: p.Request.ConfigurationSHA256, Timestamp: at}, Dispatched: true, Acknowledged: success, ReadbackVerified: success}
	}
	return milestoneFrame(t, "protection-result", struct {
		Schema    string `json:"schema"`
		Kind      string `json:"kind"`
		Receipt   any    `json:"receipt"`
		Succeeded bool   `json:"succeeded"`
		Terminal  bool   `json:"terminal"`
	}{"HostControllerProtectionResultV1", kind, receipt, success, false})
}
func TestDeploymentProtectionRecordsBothStagesWithoutRelease(t *testing.T) {
	a, g := protectionAdmissionFixture(t)
	for _, kind := range []string{"escrow", "storage"} {
		document, signature, err := a.IssueProtection(context.Background(), kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.BeforeProtection(context.Background(), kind, document, signature); err != nil {
			t.Fatal(err)
		}
		if err := a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)); err != nil {
			t.Fatal(err)
		}
	}
	if a.protectionCompleted != 2 || g.issued != 2 || g.revalidated != 2 || g.verified != 2 || len(a.records) != 10 || a.lost {
		t.Fatal("missing ordered durable protection stages")
	}
	if _, _, err := a.IssueProtection(context.Background(), "storage"); err == nil {
		t.Fatal("completed command repeated")
	}
}
func TestDeploymentProtectionRefusesInvalidAuthorityAndPreservesFailure(t *testing.T) {
	for _, fault := range []string{"missing-gate", "denied", "expired", "foreign-claim", "wrong-order", "revoked", "signature", "partial", "provider-failed", "foreign-result", "duplicate-intent"} {
		t.Run(fault, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			g.fault = fault
			if fault == "missing-gate" {
				a.gate = g.hostAdmissionGate
			}
			kind := "escrow"
			if fault == "wrong-order" {
				kind = "storage"
			}
			document, signature, err := a.IssueProtection(context.Background(), kind)
			if fault == "missing-gate" || fault == "denied" || fault == "expired" || fault == "foreign-claim" || fault == "wrong-order" {
				if err == nil || document != nil || signature != nil || len(a.records) != 4 {
					t.Fatal("invalid issuance")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "signature" {
				signature[0] ^= 1
			}
			err = a.BeforeProtection(context.Background(), kind, document, signature)
			if fault == "revoked" || fault == "signature" {
				if err == nil || len(a.records) != 4 {
					t.Fatal("invalid dispatch")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate-intent" {
				if a.BeforeProtection(context.Background(), kind, document, signature) == nil || len(a.records) != 5 {
					t.Fatal("intent replay")
				}
				return
			}
			frame := protectionResultFixture(t, a, kind, fault != "partial")
			if fault == "foreign-result" {
				frame.Document = []byte(strings.Replace(string(frame.Document), a.claim, strings.Repeat("0", 64), 1))
			}
			if a.ObserveHostFrame(context.Background(), frame) == nil {
				t.Fatal("invalid result accepted")
			}
			expected := 6
			if fault == "foreign-result" {
				expected = 5
			}
			if len(a.records) != expected || a.protectionCompleted != 0 {
				t.Fatal("failure evidence or state wrong")
			}
			before := g.issued
			if _, _, err := a.IssueProtection(context.Background(), "escrow"); err == nil || g.issued != before {
				t.Fatal("failed issuer resumed")
			}
		})
	}
}

func TestDeploymentBackupRequiresVerifiedStorageAndPreservesUncertainty(t *testing.T) {
	for _, fault := range []string{"success", "wrong-order", "foreign-storage", "partial", "provider-failed"} {
		t.Run(fault, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			if fault == "wrong-order" {
				if _, _, err := a.IssueProtection(context.Background(), "backup"); err == nil || g.issued != 0 {
					t.Fatal("backup bypassed escrow and storage")
				}
				return
			}
			for _, kind := range []string{"escrow", "storage"} {
				d, s, err := a.IssueProtection(context.Background(), kind)
				if err != nil || a.BeforeProtection(context.Background(), kind, d, s) != nil || a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)) != nil {
					t.Fatal("prerequisite failed", err)
				}
			}
			g.fault = fault
			d, s, err := a.IssueProtection(context.Background(), "backup")
			if fault == "foreign-storage" {
				if err == nil || len(a.records) != 10 {
					t.Fatal("foreign storage issued")
				}
				return
			}
			if err != nil || a.BeforeProtection(context.Background(), "backup", d, s) != nil {
				t.Fatal("dispatch", err)
			}
			err = a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, "backup", fault != "partial"))
			if fault == "success" {
				if err != nil || a.protectionCompleted != 3 || len(a.records) != 13 || a.lost {
					t.Fatal("backup stage failed", err)
				}
			} else if err == nil || a.protectionCompleted != 2 || len(a.records) != 12 || !a.lost {
				t.Fatal("uncertainty not preserved")
			}
			before := g.issued
			if _, _, err := a.IssueProtection(context.Background(), "backup"); err == nil || g.issued != before {
				t.Fatal("backup replay")
			}
		})
	}
}

func TestDeploymentBackupObservationsPersistBeforeStopping(t *testing.T) {
	for _, fault := range []string{"complete", "failed", "foreign", "duplicate", "bridge foreign", "window foreign", "window regressed", "byte valid", "byte wrong-input", "byte wrong-bucket", "byte expired", "byte canceled", "byte tampered-record", "byte duplicate", "byte owner-lost"} {
		t.Run(fault, func(t *testing.T) {
			a, _ := protectionAdmissionFixture(t)
			for _, kind := range []string{"escrow", "storage", "backup"} {
				d, s, err := a.IssueProtection(context.Background(), kind)
				if err != nil || a.BeforeProtection(context.Background(), kind, d, s) != nil || a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)) != nil {
					t.Fatal("prerequisite", err)
				}
			}
			now := a.clock().UTC().Add(time.Second)
			a.clock = func() time.Time { return now }
			r := a.backupReceipt
			p := hostmongo.BackupProgress{Backup: r.Intent.Backup, MetadataID: strings.Repeat("1", 24), Status: "done", Heartbeat: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ObservedAt: now}
			if fault == "failed" {
				p.Status = "error"
			}
			if fault == "foreign" {
				p.Backup.Name = "foreign"
			}
			report := hostoperation.BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: a.claim, Sequence: 1, Progress: &p}
			frame := milestoneFrame(t, "backup-observation", report)
			err := a.ObserveHostFrame(context.Background(), frame)
			if fault == "foreign" {
				if err == nil || len(a.records) != 13 || !a.lost {
					t.Fatal("foreign observation persisted")
				}
				return
			}
			if fault == "failed" {
				if err == nil || len(a.records) != 14 || !a.backupState.Failed() || !a.lost {
					t.Fatal("failure evidence lost")
				}
				return
			}
			if err != nil || len(a.records) != 14 || a.lost || a.backupState.Complete() {
				t.Fatal("progress incorrectly completes", err)
			}
			if fault == "duplicate" {
				if a.ObserveHostFrame(context.Background(), frame) == nil || len(a.records) != 14 {
					t.Fatal("duplicate persisted")
				}
				return
			}
			now = now.Add(time.Second)
			completion := hostmongo.BackupSnapshot{MetadataID: p.MetadataID, Name: r.Intent.Backup.Name, OperationID: r.Intent.Backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: r.Intent.ConfigurationSHA256, FirstWrite: hostmongo.Timestamp{Seconds: uint32(r.Intent.Timestamp), Increment: 1}, LastWrite: p.Heartbeat, Size: 1024, StartedAt: time.Unix(r.Intent.Timestamp, 0).UTC(), CompletedAt: now.Truncate(time.Second), ObservedAt: now}
			report = hostoperation.BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: a.claim, Sequence: 2, Completion: &completion}
			if err = a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report)); err != nil || len(a.records) != 15 || !a.backupState.Complete() || a.lost {
				t.Fatal("completion metadata not persisted", err)
			}
			for i, found := range []bool{false, true} {
				now = now.Add(time.Second)
				bridge := hostmongo.PITRBridge{Backup: completion, Found: found, ObservedAt: now}
				bridge.Backup.ObservedAt = now
				if found {
					bridge.MetadataID = strings.Repeat("2", 24)
					bridge.MetadataSHA256 = strings.Repeat("c", 64)
					bridge.Start = completion.LastWrite
					bridge.End = hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 2}
					bridge.Size = 128
					start, end := time.Unix(int64(bridge.Start.Seconds), 0).UTC(), time.Unix(int64(bridge.End.Seconds), 0).UTC()
					replica := a.replicaSet
					if fault == "bridge foreign" {
						replica = "foreign"
					}
					bridge.File = fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", replica, start.Format("20060102"), start.Format("20060102150405"), bridge.Start.Increment, end.Format("20060102150405"), bridge.End.Increment)
				}
				report = hostoperation.BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: a.claim, Sequence: uint64(3 + i), PITR: &bridge}
				err = a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report))
				if fault == "bridge foreign" && found {
					if err == nil || len(a.records) != 16 || !a.lost || a.backupState.BridgeObserved() {
						t.Fatal("foreign bridge persisted")
					}
					return
				}
				if err != nil || len(a.records) != 16+i || a.backupState.BridgeObserved() != found {
					t.Fatal("bridge persistence", err)
				}
			}
			now = now.Add(time.Second)
			window := hostmongo.PITRWindow{Backup: completion, ReplicaSet: a.replicaSet, Chunks: 1, Bytes: 128, End: report.PITR.End, IndexSHA256: strings.Repeat("d", 64), ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 2}, ObservedAt: now}
			window.Backup.ObservedAt = now
			if fault == "window foreign" {
				window.ReplicaSet = "foreign"
			}
			if fault == "window regressed" {
				window.End = completion.LastWrite
			}
			report = hostoperation.BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: a.claim, Sequence: 5, Window: &window}
			err = a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report))
			if fault == "window foreign" || fault == "window regressed" {
				if err == nil || len(a.records) != 17 || !a.lost || a.backupState.WindowObserved() {
					t.Fatal("invalid window persisted")
				}
				return
			}
			if err != nil || len(a.records) != 18 || !a.backupState.WindowObserved() || a.lost {
				t.Fatal("window not persisted", err)
			}
			if !a.owner.last.FreshAt(now) {
				t.Fatal("observation lost ownership")
			}
			if strings.HasPrefix(fault, "byte ") {
				in, ok := a.backupState.PITRVerificationInput()
				if !ok {
					t.Fatal("missing durable input")
				}
				var m struct {
					Spec struct {
						PBM struct{ Bucket, Prefix string }
					}
				}
				if json.Unmarshal(a.input.Configuration().Manifest().JSON(), &m) != nil {
					t.Fatal("manifest")
				}
				proof := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: in.SHA256(), Bucket: m.Spec.PBM.Bucket, BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: m.Spec.PBM.Prefix + "/" + in.Bridge.File, Generation: "123", Metageneration: "1", Size: in.Bridge.Size, CRC32C: "AAAAAA==", SHA256: strings.Repeat("c", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				switch fault {
				case "byte wrong-input":
					proof.InputSHA256 = strings.Repeat("0", 64)
				case "byte wrong-bucket":
					proof.Bucket = "foreign-bucket"
				case "byte expired":
					proof.ValidUntil = now
				case "byte canceled":
					cancel()
				case "byte owner-lost":
					a.owner.lost = true
				case "byte tampered-record":
					for name := range a.records {
						if err := os.WriteFile(filepath.Join(a.directory.path, name), []byte("tampered"), 0600); err != nil {
							t.Fatal(err)
						}
						break
					}
				}
				err := a.RecordPITRBytes(ctx, in, proof)
				success := fault == "byte valid" || fault == "byte duplicate"
				if (err == nil) != success {
					t.Fatal("byte persistence decision", err)
				}
				count := 18
				if success {
					count = 19
				}
				if len(a.records) != count || a.backupBytesRecorded != success {
					t.Fatal("missing receipt or invalid evidence persisted")
				}
				if fault == "byte duplicate" && (a.RecordPITRBytes(ctx, in, proof) == nil || len(a.records) != 19) {
					t.Fatal("duplicate receipt accepted")
				}
				return
			}
			if a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report)) == nil || len(a.records) != 18 {
				t.Fatal("window replay persisted")
			}
		})
	}
}
