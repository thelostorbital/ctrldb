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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type protectionGateFixture struct {
	*hostAdmissionGate
	t                             *testing.T
	a                             *deploymentHostAdmission
	storageReceipt                hostoperation.PBMStorageStepReceipt
	fault                         string
	restoreBackup                 string // restore targets: the copied backup
	restoreOplog                  uint32 // restore targets: the point-in-time second
	issued, revalidated, verified int
}

func (g *protectionGateFixture) IssueHostProtection(_ context.Context, kind string, r hostoperation.Request, claim, container string, e OwnershipEvidence, authorizedUntil time.Time) ([]byte, error) {
	g.issued++
	if authorizedUntil.IsZero() {
		return nil, errors.New("issuance without the observed window")
	}
	if g.fault == "denied" {
		return nil, errors.New("protection unavailable")
	}
	if g.fault == "named-denied" {
		return nil, namedIssueRefusalFixture{}
	}
	if g.fault == "pending" {
		return nil, hostoperation.ErrProtectionPending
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
	if kind == "restore-base" || kind == "restore-pitr" {
		return g.restorePermit(kind, r, claim, container, now, until)
	}
	if kind == "escrow" {
		desired, err := host.RenderProvisionedEscrow(g.a.input.Configuration())
		if err != nil {
			return nil, err
		}
		base := hostoperation.EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: "123456789", ObservedAt: now, ValidUntil: until}
		step := hostoperation.EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: g.a.escrowChain.NextStep(), PreviousReceiptSHA256: g.a.escrowChain.PreviousReceiptSHA256()}
		for _, secret := range desired.Secrets() {
			if secret.Key == step.Step {
				step.Parent = secret.Name
			}
		}
		return json.Marshal(step)
	}
	if kind == "access" {
		desired, err := host.RenderProvisionedAccess(g.a.input.Configuration())
		if err != nil {
			return nil, err
		}
		return json.Marshal(hostoperation.AccessProtectionPermit{Schema: "HostAccessProtectionV1", ClaimSHA256: claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: "123456789", ObservedAt: now, ValidUntil: until})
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
	base := hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: r.ExpiresAt}, ProtectionSHA256: strings.Repeat("e", 64), ObservedAt: now, ValidUntil: until}
	if g.fault == "legacy-storage" {
		return json.Marshal(base)
	}
	step := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Protection: base, Step: g.a.storageChain.NextStep(), PreviousReceiptSHA256: g.a.storageChain.PreviousReceiptSHA256()}
	if g.fault == "skipped-storage" {
		step.Step = "seal"
	}
	if g.fault == "foreign-storage-chain" {
		step.PreviousReceiptSHA256 = strings.Repeat("0", 64)
	}
	return json.Marshal(step)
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
	switch kind {
	case "escrow":
		var p hostoperation.EscrowStepProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		desired, err := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(a.protection.document)
		r := hostoperation.EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: a.claim, ConfigurationSHA256: desired.SHA256(), Step: p.Step, PermitSHA256: hex.EncodeToString(sum[:]), PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: now, Complete: success}
		if success {
			r.CompletedAt = now
		}
		if p.Step != "seal" {
			parts := strings.Split(p.Parent, "/")
			r.Version = &hostoperation.EscrowVersionWrite{Key: p.Step, Version: "projects/" + p.Protection.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`}
		}
		receipt = r
	case "storage":
		var p hostoperation.PBMStorageStepProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		g := a.gate.(*protectionGateFixture)
		prior := g.storageReceipt
		sum := sha256.Sum256(a.protection.document)
		r := hostoperation.PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: p.Step, ClaimSHA256: a.claim, ContainerID: a.container, ConfigurationSHA256: p.Protection.Request.ConfigurationSHA256, PermitSHA256: hex.EncodeToString(sum[:]), PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now, Complete: true, Progress: prior.Progress, Storage: prior.Storage}
		epoch := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
		switch p.Step {
		case "intent":
			r.Progress.CompletedStep = "prepare"
			r.Progress.Intent = hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("a", 64), ManifestSHA256: p.Protection.Request.ManifestSHA256, ConfigurationSHA256: p.Protection.Request.ConfigurationSHA256, Epoch: epoch}
		case "insert":
			r.Progress.CompletedStep = "insert"
			r.Progress.InsertDispatched, r.Progress.InsertAcknowledged = true, true
			r.Progress.InsertDispatchedAt, r.Progress.InsertAcknowledgedAt = now, now
		case "readback", "record":
			i := r.Progress.Intent
			r.Progress.CompletedStep = p.Step
			r.Progress.Observed = hostmongo.PBMStorageSnapshot{ConfigID: i.ConfigID, DocumentSHA256: i.DocumentSHA256, ManifestSHA256: i.ManifestSHA256, ConfigurationSHA256: i.ConfigurationSHA256, Epoch: i.Epoch, ClusterTime: epoch, ObservedAt: now}
			if p.Step == "record" {
				r.Storage = hostoperation.PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: a.claim, ContainerID: a.container, ProtectionSHA256: p.Protection.ProtectionSHA256, Intent: i, Observed: r.Progress.Observed}
			}
		case "verify":
			r.Progress.CompletedStep = "verify"
		}
		if !success {
			r.Complete, r.CompletedAt, r.FailureStage = false, time.Time{}, "database-insert"
		}
		g.storageReceipt = r
		receipt = r
	}
	if kind == "access" {
		var p hostoperation.AccessProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		desired, err := host.RenderProvisionedAccess(a.input.Configuration())
		if err != nil {
			t.Fatal(err)
		}
		version := func(parent, key string) hostoperation.EscrowVersionWrite {
			parts := strings.Split(parent, "/")
			return hostoperation.EscrowVersionWrite{Key: key, Version: "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`}
		}
		r := hostoperation.AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: a.claim, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: p.ProtectionSHA256, StartedAt: now, CA: version(desired.CASecret(), "ca"), Profiles: []hostoperation.AccessProfileReceipt{}, Complete: success}
		request, requestErr := a.protectionRequest()
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		for i, profile := range desired.Profiles() {
			proof := hostmongo.ApplicationAccessProof{User: profile.User, Address: "10.20.0.2", Database: profile.Databases[0], Authenticated: success, WriteReadVerified: success && profile.Role == "readWrite", WrongPasswordRefused: success, AdminReadRefused: success, ObservedAt: now}
			identity := hostmongo.ApplicationUserState{}
			if success {
				identity = hostmongo.ApplicationUserState{User: profile.User, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+1), OperationID: request.OperationID, State: "active", DocumentSHA256: strings.Repeat("b", 64), ObservedAt: now}
			} else {
				proof = hostmongo.ApplicationAccessProof{}
			}
			standby := hostmongo.ApplicationUserState{}
			if success {
				standby = identity
				standby.User = profile.StandbyUser
				standby.UserID = fmt.Sprintf("%032x", i+100)
				standby.State = "authorizationLocked"
			}
			r.Profiles = append(r.Profiles, hostoperation.AccessProfileReceipt{Profile: profile.Name, User: profile.User, Secret: version(profile.Secret, "app-"+profile.Name), Created: success, Identity: identity, Standby: standby, Proof: proof})
		}
		receipt = r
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
	for _, kind := range []string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "storage", "storage", "storage", "storage", "storage", "storage"} {
		document, signature, err := a.IssueProtection(context.Background(), kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.BeforeProtection(context.Background(), kind, document, signature); err != nil {
			t.Fatal(err)
		}
		key := a.protection.recordKey()
		if err := a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)); err != nil {
			t.Fatal(err)
		}
		if kind == "storage" {
			for _, suffix := range []string{"intent", "result", "verified"} {
				if _, ok := a.records["host-admission-"+a.operation+".protection."+key+"."+suffix+".json"]; !ok {
					t.Fatal("missing step journal", key, suffix)
				}
			}
			if !a.storageChain.Complete() && (a.protectionCompleted != 1 || a.storageReceipt != (hostoperation.PBMStorageReceipt{})) {
				t.Fatal("storage published before seal")
			}
		}
	}
	if a.storageReceipt.Observed.ConfigID == "" || !a.storageChain.Complete() {
		t.Fatal("sealed storage unavailable")
	}
	if a.protectionCompleted != 2 || g.issued != 12 || g.revalidated != 12 || g.verified != 12 || len(a.records) != 40 || a.lost {
		t.Fatal("missing ordered durable protection stages")
	}
	if _, _, err := a.IssueProtection(context.Background(), "storage"); err == nil {
		t.Fatal("completed command repeated")
	}
}
func TestDeploymentProtectionPendingEvidenceIssuesNothingAndStaysAvailable(t *testing.T) {
	a, g := protectionAdmissionFixture(t)
	records := len(a.records)
	g.fault = "pending"
	if document, signature, err := a.IssueProtection(context.Background(), "escrow"); !errors.Is(err, hostoperation.ErrProtectionPending) || document != nil || signature != nil {
		t.Fatal("pending evidence produced a command", err)
	}
	if a.lost || a.protection != nil || len(a.records) != records {
		t.Fatal("pending evidence consumed or recorded authority")
	}
	g.fault = ""
	document, signature, err := a.IssueProtection(context.Background(), "escrow")
	if err != nil || a.BeforeProtection(context.Background(), "escrow", document, signature) != nil || g.issued != 2 {
		t.Fatal("protection unavailable after evidence became current", err)
	}
}
func TestDeploymentProtectionRefusesInvalidAuthorityAndPreservesFailure(t *testing.T) {
	issueFailure := map[string]string{"missing-gate": "issue-state", "denied": "issue-gate", "named-denied": "issue-gate-storage-evidence", "expired": "issue-permit", "foreign-claim": "issue-permit", "wrong-order": "issue-state"}
	for _, fault := range []string{"missing-gate", "denied", "named-denied", "expired", "foreign-claim", "wrong-order", "revoked", "signature", "partial", "provider-failed", "foreign-result", "duplicate-intent"} {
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
			if want, refused := issueFailure[fault]; refused {
				if err == nil || document != nil || signature != nil || len(a.records) != 4 {
					t.Fatal("invalid issuance")
				}
				// The first refusing check is named; a later attempt keeps it.
				if a.issueFailure != want {
					t.Fatalf("issue refusal %q, want %q", a.issueFailure, want)
				}
				if _, _, err := a.IssueProtection(context.Background(), kind); err == nil || a.issueFailure != want {
					t.Fatal("refused issuer resumed or lost its first diagnostic")
				}
				return
			}
			if a.issueFailure != "" {
				t.Fatal("valid issuance recorded a refusal", a.issueFailure)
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
			for _, kind := range []string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "storage", "storage", "storage", "storage", "storage", "storage", "access"} {
				d, s, err := a.IssueProtection(context.Background(), kind)
				if err != nil || a.BeforeProtection(context.Background(), kind, d, s) != nil || a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)) != nil {
					t.Fatal("prerequisite failed", err)
				}
			}
			g.fault = fault
			d, s, err := a.IssueProtection(context.Background(), "backup")
			if fault == "foreign-storage" {
				if err == nil || len(a.records) != 43 {
					t.Fatal("foreign storage issued")
				}
				return
			}
			if err != nil || a.BeforeProtection(context.Background(), "backup", d, s) != nil {
				t.Fatal("dispatch", err)
			}
			err = a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, "backup", fault != "partial"))
			if fault == "success" {
				if err != nil || a.protectionCompleted != 4 || len(a.records) != 46 || a.lost {
					t.Fatal("backup stage failed", err)
				}
			} else if err == nil || a.protectionCompleted != 3 || len(a.records) != 45 || !a.lost {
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
	for _, fault := range []string{"complete", "failed", "foreign", "duplicate", "bridge foreign", "window foreign", "window regressed", "byte valid", "byte wrong-input", "byte wrong-bucket", "byte expired", "byte canceled", "byte tampered-record", "byte duplicate", "byte owner-lost", "byte activation", "byte activation-unrecorded", "byte activation-foreign", "byte activation-failed", "byte activation-unbooted"} {
		t.Run(fault, func(t *testing.T) {
			a, _ := protectionAdmissionFixture(t)
			for _, kind := range []string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "storage", "storage", "storage", "storage", "storage", "storage", "access", "backup"} {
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
				if err == nil || len(a.records) != 46 || !a.lost {
					t.Fatal("foreign observation persisted")
				}
				return
			}
			if fault == "failed" {
				if err == nil || len(a.records) != 47 || !a.backupState.Failed() || !a.lost {
					t.Fatal("failure evidence lost")
				}
				return
			}
			if err != nil || len(a.records) != 47 || a.lost || a.backupState.Complete() {
				t.Fatal("progress incorrectly completes", err)
			}
			if fault == "duplicate" {
				if a.ObserveHostFrame(context.Background(), frame) == nil || len(a.records) != 47 {
					t.Fatal("duplicate persisted")
				}
				return
			}
			now = now.Add(time.Second)
			completion := hostmongo.BackupSnapshot{MetadataID: p.MetadataID, Name: r.Intent.Backup.Name, OperationID: r.Intent.Backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: r.Intent.ConfigurationSHA256, FirstWrite: hostmongo.Timestamp{Seconds: uint32(r.Intent.Timestamp), Increment: 1}, LastWrite: p.Heartbeat, Size: 1024, StartedAt: time.Unix(r.Intent.Timestamp, 0).UTC(), CompletedAt: now.Truncate(time.Second), ObservedAt: now}
			report = hostoperation.BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: a.claim, Sequence: 2, Completion: &completion}
			if err = a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report)); err != nil || len(a.records) != 48 || !a.backupState.Complete() || a.lost {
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
					if err == nil || len(a.records) != 49 || !a.lost || a.backupState.BridgeObserved() {
						t.Fatal("foreign bridge persisted")
					}
					return
				}
				if err != nil || len(a.records) != 49+i || a.backupState.BridgeObserved() != found {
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
				if err == nil || len(a.records) != 50 || !a.lost || a.backupState.WindowObserved() {
					t.Fatal("invalid window persisted")
				}
				return
			}
			if err != nil || len(a.records) != 51 || !a.backupState.WindowObserved() || a.lost {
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
				proof := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: in.SHA256(), Bucket: m.Spec.PBM.Bucket, BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: m.Spec.PBM.Prefix + "/" + in.Bridge.File, Generation: "123", Metageneration: "1", Size: in.Bridge.Size, DecodedSize: in.Bridge.Size, CRC32C: "AAAAAA==", SHA256: strings.Repeat("c", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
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
				if strings.HasPrefix(fault, "byte activation") {
					verifyDeploymentActivation(t, a, ctx, in, proof, fault)
					return
				}
				err := a.RecordPITRBytes(ctx, in, proof)
				success := fault == "byte valid" || fault == "byte duplicate"
				if (err == nil) != success {
					t.Fatal("byte persistence decision", err)
				}
				count := 51
				if success {
					count = 52
				}
				if len(a.records) != count || a.backupBytesRecorded != success {
					t.Fatal("missing receipt or invalid evidence persisted")
				}
				if fault == "byte duplicate" && (a.RecordPITRBytes(ctx, in, proof) == nil || len(a.records) != 52) {
					t.Fatal("duplicate receipt accepted")
				}
				return
			}
			if a.ObserveHostFrame(context.Background(), milestoneFrame(t, "backup-observation", report)) == nil || len(a.records) != 51 {
				t.Fatal("window replay persisted")
			}
		})
	}
}

// activationReadyFixture proposes valid digests: derivable files are rendered
// from the admitted input and every private file shares one CA digest.
func activationReadyFixture(t *testing.T, a *deploymentHostAdmission) (hostoperation.ActivationReady, hostoperation.BootConfiguration) {
	t.Helper()
	request, err := a.protectionRequest()
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.input.Configuration()
	layout, err := hostlayout.New(a.input.StackDirectory(), a.input.DataMount())
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := host.RenderStack(netip.MustParseAddr(cfg.PrivateAddress()), request.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	ready := hostoperation.ActivationReady{Schema: "HostActivationReadyV1", ClaimSHA256: a.claim}
	for _, path := range []string{"config/mongod.json", "engine/containerd.toml", "engine/daemon.json", "secrets/mongod-keyfile", "secrets/pbm-agent.yaml", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "tls/pbm/ca.pem"} {
		data := []byte("synthetic")
		switch path {
		case "config/mongod.json":
			data = stack.MongodJSON()
		case "engine/containerd.toml":
			data = engine.ContainerdTOML()
		case "engine/daemon.json":
			data = engine.DaemonJSON()
		}
		sum := sha256.Sum256(data)
		ready.Files = append(ready.Files, hostoperation.BootFileDigest{Path: path, SHA256: hex.EncodeToString(sum[:])})
	}
	b := hostoperation.BootConfiguration{PrivateAddress: cfg.PrivateAddress(), ReplicaSet: request.ReplicaSet, MemberDNS: request.MemberDNS, StackDirectory: layout.StackDirectory(), DataMount: layout.DataMount(), FilesystemUUID: request.FilesystemUUID, ManifestSHA256: request.ManifestSHA256, BundleSHA256: request.BundleSHA256, EngineSHA256: engine.SHA256(), RuntimeSHA256: hostruntime.CatalogSHA256(), Files: ready.Files}
	b.BackupSchedule.Time, b.BackupSchedule.JitterMinutes = cfg.BackupSchedule()
	b.Resources = hostoperation.BootResourceIdentity{Project: request.Project, ProjectNumber: "123456789", Zone: request.Zone, InstanceName: cfg.Instance(), InstanceID: request.InstanceID, ServiceAccount: cfg.HostServiceAccount(), BootDisk: hostoperation.BootDiskIdentity{Name: cfg.Instance() + "-boot", ID: "9001", DeviceName: request.BootDevice}, DataDisk: hostoperation.BootDiskIdentity{Name: cfg.DataDisk(), ID: "9002", DeviceName: request.DataDevice}}
	b.Control = hostlock.Target{Project: request.Project, ProjectNumber: b.Resources.ProjectNumber, Environment: cfg.Environment(), Bucket: "example-control", BucketGeneration: "123456789", BucketCreatedAt: a.clock().UTC().Add(-time.Minute)}
	return ready, b
}

func (g *protectionGateFixture) IssueHostActivation(_ context.Context, request hostoperation.Request, claim string, ready hostoperation.ActivationReady, completion string, e OwnershipEvidence) ([]byte, error) {
	g.issued++
	if e.SHA256() == "" || !sha256Pattern.MatchString(completion) {
		return nil, errors.New("no owner or completion")
	}
	_, b := activationReadyFixture(g.t, g.a)
	b.Files = ready.Files
	now := g.a.clock().UTC()
	return json.Marshal(hostoperation.BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: request.OperationID, ClaimSHA256: claim, Configuration: b, ProtectionSHA256: strings.Repeat("e", 64), CompletionSHA256: completion, IssuedAt: now, InstallBefore: now.Add(20 * time.Second)})
}
func (g *protectionGateFixture) RevalidateHostActivation(_ context.Context, _ hostoperation.Request, e OwnershipEvidence, document []byte) error {
	g.revalidated++
	if e.SHA256() == "" || g.fault == "revoked" {
		return errors.New("revoked")
	}
	document[0] ^= 1
	return nil
}

// verifyDeploymentActivation continues from complete backup evidence: only a
// recorded PITR byte receipt and the host's own proposal can yield one grant.
func verifyDeploymentActivation(t *testing.T, a *deploymentHostAdmission, ctx context.Context, in hostoperation.PITRVerificationInput, proof hostoperation.PITRByteVerification, fault string) {
	t.Helper()
	g := a.gate.(*protectionGateFixture)
	g.t = t
	if fault != "byte activation-unrecorded" {
		if err := a.RecordPITRBytes(ctx, in, proof); err != nil {
			t.Fatal(err)
		}
	}
	ready, _ := activationReadyFixture(t, a)
	if fault == "byte activation-foreign" {
		ready.ClaimSHA256 = strings.Repeat("0", 64)
	}
	err := a.ObserveHostFrame(ctx, milestoneFrame(t, "activation-ready", ready))
	if fault == "byte activation-foreign" {
		if err == nil || !a.lost || a.activation.ready != nil {
			t.Fatal("foreign activation proposal accepted")
		}
		return
	}
	if err != nil {
		t.Fatal("activation proposal", err)
	}
	document, signature, err := a.IssueActivation(ctx, ready)
	if fault == "byte activation-unrecorded" {
		if err == nil || document != nil || !a.lost {
			t.Fatal("grant signed without recorded PITR bytes")
		}
		return
	}
	if err != nil || a.BeforeActivation(ctx, document, signature) != nil {
		t.Fatal("activation", err)
	}
	grant, err := hostoperation.VerifyBootAuthorization(a.public, document, signature, a.clock().UTC())
	completion := a.records["host-admission-"+a.operation+".backup.pitr.bytes.json"].data
	sum := sha256.Sum256(completion)
	if err != nil || grant.SHA256() == "" || !strings.Contains(string(document), hex.EncodeToString(sum[:])) {
		t.Fatal("grant not bound to recorded PITR evidence", err)
	}
	digest := sha256.Sum256(document)
	result := struct {
		Schema    string                         `json:"schema"`
		Receipt   hostoperation.ActivationResult `json:"receipt"`
		Succeeded bool                           `json:"succeeded"`
	}{"HostControllerActivationResultV1", hostoperation.ActivationResult{Schema: "HostActivationResultV1", ClaimSHA256: a.claim, AuthorizationSHA256: hex.EncodeToString(digest[:]), Automation: automationFixture(grant.Configuration(), a.pin(), a.clock().UTC()), RecordedAt: a.clock().UTC()}, fault != "byte activation-failed"}
	if fault == "byte activation-unbooted" {
		// A grant installed without a verified boot guard and timers would not
		// survive a reboot and is never accepted as activation.
		result.Receipt.Automation.Verified = false
	}
	err = a.ObserveHostFrame(ctx, milestoneFrame(t, "activation-result", result))
	if fault == "byte activation-failed" || fault == "byte activation-unbooted" {
		if err == nil || a.activation.done || !a.lost {
			t.Fatal("failed activation reported as complete")
		}
		if _, ok := a.records["host-admission-"+a.operation+".activation.result.json"]; !ok {
			t.Fatal("failed activation evidence lost")
		}
		return
	}
	if err != nil || !a.activation.done || a.lost {
		t.Fatal("verified activation not recorded", err)
	}
	if _, _, err := a.IssueActivation(ctx, ready); err == nil || !a.lost {
		t.Fatal("second grant issued after activation")
	}
}

func automationFixture(c hostoperation.BootConfiguration, pin string, at time.Time) hostsystemd.AutomationReceipt {
	units, _ := hostsystemd.RenderAutomation(c.StackDirectory, c.DataMount, c.BundleSHA256, pin, c.BackupSchedule)
	return hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.7", Written: units.Names(), Changes: []hostsystemd.UnitFileChange{}, ReplyAccepted: true, Started: units.Timers(), Verified: true, ObservedAt: at}
}

// A diagnostic survives the real controller persistence boundary but grants no
// success, retry, provider verification, or next-stage authority.
func TestDeploymentStorageFailureStageIsPreservedWithoutAdvance(t *testing.T) {
	for _, stage := range []string{"database-insert", "storage-permit", "untrusted provider text"} {
		t.Run(stage, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			ctx := context.Background()
			for i := 0; i < 5; i++ {
				d, s, err := a.IssueProtection(ctx, "escrow")
				if err != nil || a.BeforeProtection(ctx, "escrow", d, s) != nil || a.ObserveHostFrame(ctx, protectionResultFixture(t, a, "escrow", true)) != nil {
					t.Fatal("escrow prerequisite", err)
				}
			}
			d, s, err := a.IssueProtection(ctx, "storage")
			if err != nil || a.BeforeProtection(ctx, "storage", d, s) != nil {
				t.Fatal("storage admission", err)
			}
			verified := g.verified
			frame := milestoneFrame(t, "protection-result", struct {
				Schema    string                              `json:"schema"`
				Kind      string                              `json:"kind"`
				Receipt   hostoperation.PBMStorageStepReceipt `json:"receipt"`
				Succeeded bool                                `json:"succeeded"`
				Terminal  bool                                `json:"terminal"`
			}{"HostControllerProtectionResultV1", "storage", hostoperation.PBMStorageStepReceipt{FailureStage: stage}, false, false})
			if a.ObserveHostFrame(ctx, frame) == nil || !a.lost || a.protectionCompleted != 1 || g.verified != verified {
				t.Fatal("failed storage advanced")
			}
			record, found := a.records["host-admission-"+a.operation+".protection.storage.admit.result.json"]
			if stage == "untrusted provider text" {
				if found {
					t.Fatal("unbounded diagnostic persisted")
				}
			} else {
				var persisted struct{ Frame hostoperation.ControllerFrame }
				if !found || json.Unmarshal(record.data, &persisted) != nil || string(persisted.Frame.Document) != string(frame.Document) {
					t.Fatal("diagnostic not preserved")
				}
			}
			issued := g.issued
			if _, _, err := a.IssueProtection(ctx, "storage"); err == nil || g.issued != issued {
				t.Fatal("failure authorized retry")
			}
		})
	}
}

func TestDeploymentStorageChainRejectsInvalidProgress(t *testing.T) {
	for _, fault := range []string{"legacy-storage", "skipped-storage", "foreign-storage-chain", "foreign-result", "provider-failed", "partial"} {
		t.Run(fault, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			ctx := context.Background()
			for i := 0; i < 5; i++ {
				d, sig, err := a.IssueProtection(ctx, "escrow")
				if err != nil || a.BeforeProtection(ctx, "escrow", d, sig) != nil || a.ObserveHostFrame(ctx, protectionResultFixture(t, a, "escrow", true)) != nil {
					t.Fatal("escrow prerequisite", err)
				}
			}
			// Admit and intent are verified first: subsequent rejection must
			// leave their immutable prefix intact without publishing storage.
			for i := 0; i < 2; i++ {
				d, sig, err := a.IssueProtection(ctx, "storage")
				if err != nil || a.BeforeProtection(ctx, "storage", d, sig) != nil || a.ObserveHostFrame(ctx, protectionResultFixture(t, a, "storage", true)) != nil {
					t.Fatal("storage prerequisite", err)
				}
			}
			g.fault = fault
			previous, next := a.storageChain.PreviousReceiptSHA256(), a.storageChain.NextStep()
			before := len(a.records)
			d, sig, err := a.IssueProtection(ctx, "storage")
			if fault == "legacy-storage" || fault == "skipped-storage" || fault == "foreign-storage-chain" {
				if err == nil || len(a.records) != before {
					t.Fatal("invalid permit issued")
				}
			} else {
				if err != nil || a.BeforeProtection(ctx, "storage", d, sig) != nil {
					t.Fatal("dispatch", err)
				}
				frame := protectionResultFixture(t, a, "storage", fault != "partial")
				if fault == "foreign-result" {
					frame.Document = []byte(strings.Replace(string(frame.Document), a.claim, strings.Repeat("0", 64), 1))
				}
				if a.ObserveHostFrame(ctx, frame) == nil {
					t.Fatal("invalid result accepted")
				}
				want := before + 2
				if fault == "foreign-result" {
					want--
				}
				if len(a.records) != want {
					t.Fatal("failure evidence", len(a.records), want)
				}
			}
			if !a.lost || a.storageChain.PreviousReceiptSHA256() != previous || a.storageChain.NextStep() != next || a.protectionCompleted != 1 || a.storageReceipt != (hostoperation.PBMStorageReceipt{}) {
				t.Fatal("failed storage advanced or published")
			}
		})
	}
}

// namedIssueRefusalFixture is a gate refusal that names its fixed check.
type namedIssueRefusalFixture struct{}

func (namedIssueRefusalFixture) Error() string        { return "sensitive-provider-text" }
func (namedIssueRefusalFixture) IssueRefusal() string { return "storage-evidence" }
