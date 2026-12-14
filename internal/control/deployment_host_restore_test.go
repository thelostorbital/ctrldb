// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// restorePermit renders the gate's restore permit for an isolated target: the
// copied backup, a source member other than the target, and for PITR the
// recovery second.
func (g *protectionGateFixture) restorePermit(kind string, r hostoperation.Request, claim, container string, now, until time.Time) ([]byte, error) {
	desired, err := host.RenderProvisionedPBMStorage(g.a.input.Configuration())
	if err != nil {
		return nil, err
	}
	p := hostoperation.RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: r.ExpiresAt}, BackupName: g.restoreBackup, SourceMember: "source.example.internal:27017", ObservedAt: now, ValidUntil: until}
	if kind == "restore-pitr" {
		p.OplogSeconds = g.restoreOplog
	}
	if g.fault == "source-member" {
		p.SourceMember = r.MemberDNS + ":27017"
	}
	return json.Marshal(p)
}

// restoreResultFrame is what a target reports after the dispatched restore
// completed and its canaries were read back.
func restoreResultFrame(t *testing.T, a *deploymentHostAdmission, lastWrite uint32, fault string) hostoperation.ControllerFrame {
	t.Helper()
	var p hostoperation.RestoreRehearsalPermit
	if json.Unmarshal(a.protection.document, &p) != nil {
		t.Fatal("restore permit")
	}
	now := a.clock().UTC()
	dispatch := func(q hostmongo.RestoreRequest) hostmongo.RestoreDispatchReceipt {
		oid := bson.NewObjectID()
		raw, name, err := hostmongo.RestoreCommandDocument(oid, now.Unix(), q)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		return hostmongo.RestoreDispatchReceipt{Intent: hostmongo.RestoreCommandIntent{Kind: q.Kind, CommandID: oid.Hex(), Name: name, BackupName: q.BackupName, OplogSeconds: q.OplogSeconds, DocumentSHA256: hex.EncodeToString(sum[:]), Timestamp: now.Unix()}, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
	}
	backup := hostmongo.BackupSnapshot{Name: p.BackupName, LastWrite: hostmongo.Timestamp{Seconds: lastWrite, Increment: 1}}
	r := hostoperation.RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: a.claim, Kind: p.Kind, Backup: backup, Window: &hostmongo.PITRWindow{Backup: backup, End: hostmongo.Timestamp{Seconds: uint32(now.Unix() - 60), Increment: 1}}, DispatchedAt: now, CompletedAt: now.Add(time.Second), RecoverySecs: 1, Verified: true}
	point := int64(lastWrite)
	if p.Kind == "restore-base" {
		resync := dispatch(hostmongo.RestoreRequest{Kind: "resync"})
		r.Resync = &resync
	} else {
		point = int64(p.OplogSeconds)
	}
	r.Restore = dispatch(hostmongo.RestoreRequest{Kind: "restore", BackupName: p.BackupName, OplogSeconds: p.OplogSeconds})
	i := r.Restore.Intent
	r.Progress = hostmongo.RestoreProgress{Name: i.Name, CommandID: i.CommandID, Backup: p.BackupName, Status: "done", PITR: int64(p.OplogSeconds), Terminal: true, Found: true, ObservedAt: now}
	newest := time.Unix(point-60, 0).UTC()
	if fault == "canary-after-point" {
		newest = time.Unix(point+60, 0).UTC()
	}
	r.Canaries = hostmongo.CanaryObservation{Newest: newest.Format(time.RFC3339), NewestAt: newest, Count: 9, ObservedAt: now}
	return milestoneFrame(t, "protection-result", struct {
		Schema    string `json:"schema"`
		Kind      string `json:"kind"`
		Receipt   any    `json:"receipt"`
		Succeeded bool   `json:"succeeded"`
		Terminal  bool   `json:"terminal"`
	}{"HostControllerProtectionResultV1", p.Kind, r, true, false})
}

// restoreProtectionFixture is an admitted, initialized restore target whose
// copied backup's last write was an hour ago.
func restoreProtectionFixture(t *testing.T) (*deploymentHostAdmission, *protectionGateFixture, uint32) {
	t.Helper()
	a, _, base, clock := admittedHostMode(t, hostoperation.RestoreRehearsalMode)
	if !a.input.RestoreRehearsal() || !slices.Equal(a.kinds(), hostoperation.RestoreKinds()) {
		t.Fatal("restore admission lost its mode")
	}
	now := clock.Now().UTC()
	g := &protectionGateFixture{hostAdmissionGate: base, a: a, restoreBackup: "ctrldb-" + bson.NewObjectID().Hex(), restoreOplog: uint32(now.Add(-10 * time.Minute).Unix())}
	a.gate = g
	if err := a.ObserveHostFrame(context.Background(), milestoneFrame(t, "initialized", initializationReport(t, a, clock))); err != nil {
		t.Fatal(err)
	}
	if err := a.ObserveHostFrame(context.Background(), readyFrame(t, a.claim)); err != nil {
		t.Fatal(err)
	}
	return a, g, uint32(now.Add(-time.Hour).Unix())
}

// restoreStep issues, dispatches and records the next command of the target's
// fixed order, returning its journal key and the first refusal.
func restoreStep(t *testing.T, a *deploymentHostAdmission, lastWrite uint32, fault string) (string, error) {
	t.Helper()
	ctx := context.Background()
	kind := a.kinds()[a.protectionCompleted]
	document, signature, err := a.IssueProtection(ctx, kind)
	if err != nil {
		return kind, err
	}
	if err := a.BeforeProtection(ctx, kind, document, signature); err != nil {
		return kind, err
	}
	key := a.protection.recordKey()
	frame := restoreResultFrame
	if kind == "storage" {
		frame = func(t *testing.T, a *deploymentHostAdmission, _ uint32, _ string) hostoperation.ControllerFrame {
			return protectionResultFixture(t, a, kind, true)
		}
	}
	return key, a.ObserveHostFrame(ctx, frame(t, a, lastWrite, fault))
}

func TestRestoreProtectionRecordsBothVerifiedRestoresInOrder(t *testing.T) {
	a, g, lastWrite := restoreProtectionFixture(t)
	var sent []string
	for i := 0; a.protectionCompleted < len(hostoperation.RestoreKinds()) && i < 16; i++ {
		key, err := restoreStep(t, a, lastWrite, "")
		if err != nil {
			t.Fatal(key, err)
		}
		sent = append(sent, key)
	}
	n := len(sent)
	if n < 3 || !slices.Equal(sent[n-2:], []string{"restore-base", "restore-pitr"}) || !a.storageChain.Complete() {
		t.Fatal("restore commands out of order", sent)
	}
	for _, key := range sent[:n-2] {
		if !strings.HasPrefix(key, "storage.") {
			t.Fatal("non-storage command before the restores", sent)
		}
	}
	if a.protectionCompleted != 3 || len(a.restoreReceipts) != 2 || a.restoreBase == nil || a.restoreBase.Kind != "restore-base" || a.restoreReceipts[1].Kind != "restore-pitr" || a.restoreReceipts[1].Progress.PITR != int64(g.restoreOplog) || a.lost {
		t.Fatal("verified restores not recorded", a.protectionCompleted, len(a.restoreReceipts))
	}
	if g.issued != n || g.revalidated != n || g.verified != n {
		t.Fatal("provider authority skipped", g.issued, g.revalidated, g.verified, n)
	}
	for _, key := range []string{"restore-base", "restore-pitr"} {
		for _, suffix := range []string{"intent", "result", "verified"} {
			if _, ok := a.records["host-admission-"+a.operation+".protection."+key+"."+suffix+".json"]; !ok {
				t.Fatal("missing restore journal", key, suffix)
			}
		}
	}
	if _, _, err := a.IssueProtection(context.Background(), "restore-pitr"); err == nil {
		t.Fatal("completed restore repeated")
	}
}

func TestRestoreProtectionRefusesDeploymentCommandsAndUnverifiedRestores(t *testing.T) {
	for _, fault := range []string{"deployment-command", "source-member", "pitr-before-base", "canary-after-point"} {
		t.Run(fault, func(t *testing.T) {
			a, g, lastWrite := restoreProtectionFixture(t)
			if fault == "deployment-command" {
				if _, _, err := a.IssueProtection(context.Background(), "escrow"); err == nil || g.issued != 0 {
					t.Fatal("deployment command issued to a restore target", err)
				}
				return
			}
			g.fault = fault
			if fault == "pitr-before-base" {
				g.restoreOplog = lastWrite // not after the base backup's last write
			}
			var key string
			var err error
			for i := 0; err == nil && a.protectionCompleted < len(hostoperation.RestoreKinds()) && i < 16; i++ {
				key, err = restoreStep(t, a, lastWrite, fault)
			}
			want := map[string]struct {
				key      string
				receipts int
			}{"source-member": {"restore-base", 0}, "pitr-before-base": {"restore-pitr", 1}, "canary-after-point": {"restore-base", 0}}[fault]
			if err == nil || key != want.key || len(a.restoreReceipts) != want.receipts || a.protectionCompleted == 3 {
				t.Fatal("unverified restore accepted", key, err, len(a.restoreReceipts))
			}
		})
	}
}

// Live attempt 151: the target reported a failed base restore and closed its
// stream; the refresh's observation, cancelled by that EOF, marked the
// admission lost before the queued report was drained. A failed report is
// still recorded as evidence; a success report is not, and neither advances.
func TestRestoreFailureReportIsRecordedAfterAdmissionLoss(t *testing.T) {
	for _, succeeded := range []bool{false, true} {
		a, _, lastWrite := restoreProtectionFixture(t)
		ctx := context.Background()
		for i := 0; a.kinds()[a.protectionCompleted] != "restore-base" && i < 16; i++ {
			if key, err := restoreStep(t, a, lastWrite, ""); err != nil {
				t.Fatal(key, err)
			}
		}
		document, signature, err := a.IssueProtection(ctx, "restore-base")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.BeforeProtection(ctx, "restore-base", document, signature); err != nil {
			t.Fatal(err)
		}
		receipt := hostoperation.RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: a.claim, Kind: "restore-base"}
		receipt.Progress = hostmongo.RestoreProgress{Status: "error", Failed: true, Reason: "mongorestore refused its options", Terminal: true, Found: true}
		frame := milestoneFrame(t, "protection-result", struct {
			Schema    string `json:"schema"`
			Kind      string `json:"kind"`
			Receipt   any    `json:"receipt"`
			Succeeded bool   `json:"succeeded"`
			Terminal  bool   `json:"terminal"`
		}{"HostControllerProtectionResultV1", "restore-base", receipt, false, false})
		if succeeded {
			frame = restoreResultFrame(t, a, lastWrite, "")
		}
		a.lost = true
		if err := a.ObserveHostFrame(ctx, frame); err == nil {
			t.Fatal("report advanced a lost admission")
		}
		_, recorded := a.records["host-admission-"+a.operation+".protection.restore-base.result.json"]
		if recorded == succeeded || a.restoreBase != nil || len(a.restoreReceipts) != 0 || a.protectionCompleted == 3 {
			t.Fatal("lost admission recorded the wrong report or advanced", succeeded, recorded)
		}
	}
}
