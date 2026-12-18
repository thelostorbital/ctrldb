// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type fakeRestoreReader struct {
	fault      string
	now        time.Time
	backup     hostmongo.BackupSnapshot
	dispatched []hostmongo.RestoreRequest
	reads      int
	windows    int
}

func (r *fakeRestoreReader) Dispatch(ctx context.Context, q hostmongo.RestoreRequest, a hostmongo.RestoreDispatchAuthority) (hostmongo.RestoreDispatchReceipt, error) {
	r.dispatched = append(r.dispatched, q)
	oid := bson.NewObjectID()
	raw, name, err := hostmongo.RestoreCommandDocument(oid, r.now.Unix(), q)
	if err != nil {
		return hostmongo.RestoreDispatchReceipt{}, err
	}
	intent := hostmongo.RestoreCommandIntent{Kind: q.Kind, CommandID: oid.Hex(), Name: name, BackupName: q.BackupName, OplogSeconds: q.OplogSeconds, DocumentSHA256: sha256HexBytes(raw), Timestamp: r.now.Unix()}
	if err := a.BeforeRestoreCommand(ctx, intent); err != nil {
		return hostmongo.RestoreDispatchReceipt{}, err
	}
	if err := a.RevalidateRestoreCommand(ctx, intent); err != nil {
		return hostmongo.RestoreDispatchReceipt{}, err
	}
	receipt := hostmongo.RestoreDispatchReceipt{Intent: intent, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
	if r.fault == q.Kind+" lost" {
		receipt.Acknowledged, receipt.ReadbackVerified = false, false
		_ = a.RecordRestoreCommand(ctx, receipt)
		return receipt, errors.New("lost")
	}
	return receipt, a.RecordRestoreCommand(ctx, receipt)
}
func (r *fakeRestoreReader) CopiedBackup(context.Context, hostmongo.BackupIdentity, string) (hostmongo.BackupSnapshot, error) {
	r.reads++
	if r.fault == "catalogue never synced" || (r.fault == "catalogue late" && r.reads < 3) {
		return hostmongo.BackupSnapshot{}, errors.New("pending")
	}
	return r.backup, nil
}

// CopiedWindow, like the live catalogue, re-reads the backup inside each
// window read, so the window's backup carries a later read time (live attempt
// 147). "window growing" models chunks still arriving during the resync.
func (r *fakeRestoreReader) CopiedWindow(context.Context, hostmongo.BackupIdentity, string) (hostmongo.PITRWindow, error) {
	r.windows++
	end := r.now.Add(-time.Minute)
	if r.fault == "short window" {
		end = r.now.Add(-10 * time.Minute)
	}
	chunks := 4
	switch {
	case r.fault == "window growing" && r.windows < 4:
		chunks, end = r.windows, r.now.Add(time.Duration(r.windows-5)*time.Minute)
	case r.fault == "window never settles":
		chunks = r.windows
	case r.fault == "window names another backup":
		other := r.backup
		other.Name += "x"
		return hostmongo.PITRWindow{Backup: other, Chunks: chunks}, nil
	}
	read := r.backup
	read.ObservedAt = r.backup.ObservedAt.Add(time.Duration(r.windows) * time.Second)
	return hostmongo.PITRWindow{Backup: read, Chunks: chunks, End: hostmongo.Timestamp{Seconds: uint32(end.Unix()), Increment: 1}, ObservedAt: read.ObservedAt}, nil
}
func (r *fakeRestoreReader) Progress(_ context.Context, i hostmongo.RestoreCommandIntent) (hostmongo.RestoreProgress, error) {
	r.reads++
	status, failed := "done", false
	if r.fault == "restore error" {
		status, failed = "error", true
	}
	if r.reads%2 == 1 {
		status, failed = "running", false
	}
	pitr := int64(i.OplogSeconds)
	return hostmongo.RestoreProgress{Name: i.Name, CommandID: i.CommandID, Backup: i.BackupName, Status: status, PITR: pitr, Failed: failed, Terminal: status != "running", Found: true, ObservedAt: r.now}, nil
}
func (r *fakeRestoreReader) Canaries(context.Context) (hostmongo.CanaryObservation, error) {
	point := r.backup.LastWrite.Seconds
	if r.fault == "pitr" || r.fault == "pitr after" {
		point = uint32(r.now.Add(-2 * time.Minute).Unix())
	}
	newest := time.Unix(int64(point)-120, 0).UTC()
	switch r.fault {
	case "canary after point", "pitr after":
		newest = time.Unix(int64(point)+60, 0).UTC()
	case "canary too old":
		newest = time.Unix(int64(point)-3600, 0).UTC()
	case "no canary":
		return hostmongo.CanaryObservation{ObservedAt: r.now}, nil
	}
	return hostmongo.CanaryObservation{Newest: newest.Format(time.RFC3339), NewestAt: newest, Count: 12, ObservedAt: r.now}, nil
}

func restorePermitFixture(t *testing.T, kind string, now time.Time, backup string, oplog uint32) (*SignedRestoreRehearsal, ed25519.PrivateKey) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(nil)
	h := strings.Repeat("a", 64)
	p := RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: PBMStorageProtectionRequest{h, strings.Repeat("b", 64), "example-project", "us-central1-a", "1234567890123456789", strings.Repeat("c", 64), strings.Repeat("d", 64), now.Add(20 * time.Minute)}, BackupName: backup, SourceMember: "source.example.internal:27017", OplogSeconds: oplog, ObservedAt: now, ValidUntil: now.Add(25 * time.Second)}
	document, _ := json.Marshal(p)
	signed, err := VerifyRestoreRehearsalPermit(public, document, ed25519.Sign(private, document), now.Add(time.Second))
	if err != nil {
		t.Fatal("permit", err)
	}
	return signed, private
}

func restoreAuthorityFixture(permit *SignedRestoreRehearsal, baseDone bool, fault string) *hostRestoreAuthority {
	a := &hostRestoreAuthority{claim: permit.permit.Request.ClaimSHA256, permit: permit, baseDone: baseDone, records: map[string]jobEvidence{}}
	checks := 0
	a.verify = func(context.Context) error {
		checks++
		if fault == "custody lost" && checks > 1 {
			return errInitialization
		}
		return nil
	}
	a.store = func(_ context.Context, name string, value any) error {
		if _, exists := a.records[name]; exists {
			return errInitialization
		}
		data, _ := json.Marshal(value)
		a.records[name] = jobEvidence{name: name, data: data}
		return nil
	}
	return a
}

func TestRestoreRehearsalVerifiesBaseAndPointInTime(t *testing.T) {
	restorePollInterval, resyncLimit = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { restorePollInterval, resyncLimit = 5*time.Second, 10*time.Minute })
	now := time.Now().UTC().Truncate(time.Second)
	name := "ctrldb-" + bson.NewObjectID().Hex()
	backup := hostmongo.BackupSnapshot{Name: name, LastWrite: hostmongo.Timestamp{Seconds: uint32(now.Add(-time.Hour).Unix()), Increment: 1}}
	base, _ := restorePermitFixture(t, "restore-base", now, name, 0)
	reader := &fakeRestoreReader{now: now, backup: backup, fault: "catalogue late"}
	a := restoreAuthorityFixture(base, false, "")
	got, err := rehearseRestore(context.Background(), a, reader, func() time.Time { return now })
	if err != nil || !got.Verified || got.Resync == nil || got.Window == nil || got.Backup.Name != name || got.Progress.Status != "done" || len(reader.dispatched) != 2 || reader.dispatched[0].Kind != "resync" || reader.dispatched[1].OplogSeconds != 0 {
		t.Fatal("base restore", err, got)
	}
	raw, _ := json.Marshal(got)
	if base.ValidateRestoreReceipt(raw, true) != nil {
		t.Fatal("controller rejected a verified base receipt")
	}
	// Chunks still arriving after the backup appears: the base restore waits
	// for an unchanged window and reports the backup as that window read it.
	growing := &fakeRestoreReader{now: now, backup: backup, fault: "window growing"}
	settled, err := rehearseRestore(context.Background(), restoreAuthorityFixture(base, false, ""), growing, func() time.Time { return now })
	if err != nil || !settled.Verified || settled.Window == nil || settled.Window.Chunks != 4 || growing.windows < 5 || settled.Backup != settled.Window.Backup || settled.Backup.ObservedAt.Equal(backup.ObservedAt) {
		t.Fatal("base restore did not wait for a settled window", err, settled)
	}
	if raw, _ := json.Marshal(settled); base.ValidateRestoreReceipt(raw, true) != nil {
		t.Fatal("controller rejected a settled base receipt")
	}
	for _, record := range []string{"restore.base.permit.json", "restore.base.resync.intent.json", "restore.base.resync.result.json", "restore.base.restore.intent.json", "restore.base.restore.result.json", "restore.base.result.json"} {
		if _, ok := a.records[record]; !ok {
			t.Fatal("missing record", record, slices.Sorted(maps.Keys(a.records)))
		}
	}
	oplog := uint32(now.Add(-2 * time.Minute).Unix())
	pitr, _ := restorePermitFixture(t, "restore-pitr", now, name, oplog)
	reader = &fakeRestoreReader{now: now, backup: backup, fault: "pitr"}
	got, err = rehearseRestore(context.Background(), restoreAuthorityFixture(pitr, true, ""), reader, func() time.Time { return now })
	if err != nil || !got.Verified || got.Resync != nil || got.Window == nil || len(reader.dispatched) != 1 || reader.dispatched[0].OplogSeconds != oplog {
		t.Fatal("pitr restore", err, got)
	}
	raw, _ = json.Marshal(got)
	if pitr.ValidateRestoreReceipt(raw, true) != nil || base.ValidateRestoreReceipt(raw, true) == nil {
		t.Fatal("pitr receipt binding")
	}
}

func TestRestoreRehearsalRefusesUnverifiedOutcomes(t *testing.T) {
	restorePollInterval, resyncLimit = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { restorePollInterval, resyncLimit = 5*time.Second, 10*time.Minute })
	now := time.Now().UTC().Truncate(time.Second)
	name := "ctrldb-" + bson.NewObjectID().Hex()
	backup := hostmongo.BackupSnapshot{Name: name, LastWrite: hostmongo.Timestamp{Seconds: uint32(now.Add(-time.Hour).Unix()), Increment: 1}}
	for _, fault := range []string{"resync lost", "catalogue never synced", "restore lost", "restore error", "canary after point", "canary too old", "no canary", "custody lost", "pitr without base", "short window", "pitr after", "window never settles", "window names another backup"} {
		t.Run(fault, func(t *testing.T) {
			kind, oplog, baseDone := "restore-base", uint32(0), false
			if strings.HasPrefix(fault, "pitr") || fault == "short window" {
				kind, oplog, baseDone = "restore-pitr", uint32(now.Add(-2*time.Minute).Unix()), fault != "pitr without base"
			}
			permit, _ := restorePermitFixture(t, kind, now, name, oplog)
			reader := &fakeRestoreReader{now: now, backup: backup, fault: fault}
			got, err := rehearseRestore(context.Background(), restoreAuthorityFixture(permit, baseDone, fault), reader, func() time.Time { return now })
			if err == nil || got.Verified {
				t.Fatal("unverified restore accepted", got)
			}
			raw, _ := json.Marshal(got)
			if permit.ValidateRestoreReceipt(raw, true) == nil {
				t.Fatal("failed receipt validates as success")
			}
			if permit.ValidateRestoreReceipt(raw, false) != nil {
				t.Fatal("partial failure receipt rejected")
			}
			for _, q := range reader.dispatched {
				if q.Kind == "restore" && (fault == "resync lost" || fault == "catalogue never synced" || fault == "pitr without base" || fault == "short window" || strings.HasPrefix(fault, "window")) {
					t.Fatal("restore dispatched without its prerequisite")
				}
			}
		})
	}
}

func TestRestorePermitRequiresExactSignedScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	name := "ctrldb-" + bson.NewObjectID().Hex()
	public, private, _ := ed25519.GenerateKey(nil)
	h := strings.Repeat("a", 64)
	valid := RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: "restore-pitr", Request: PBMStorageProtectionRequest{h, h, "example-project", "us-central1-a", "1234567890123456789", h, h, now.Add(20 * time.Minute)}, BackupName: name, SourceMember: "source.example.internal:27017", OplogSeconds: uint32(now.Add(-time.Minute).Unix()), ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
	sign := func(p RestoreRehearsalPermit) ([]byte, []byte) {
		d, _ := json.Marshal(p)
		return d, ed25519.Sign(private, d)
	}
	d, s := sign(valid)
	if _, err := VerifyRestoreRehearsalPermit(public, d, s, now.Add(time.Second)); err != nil {
		t.Fatal("valid permit rejected", err)
	}
	for name, edit := range map[string]func(*RestoreRehearsalPermit){
		"base with oplog":   func(p *RestoreRehearsalPermit) { p.Kind = "restore-base" },
		"pitr without time": func(p *RestoreRehearsalPermit) { p.OplogSeconds = 0 },
		"future point":      func(p *RestoreRehearsalPermit) { p.OplogSeconds = uint32(now.Add(time.Minute).Unix()) },
		"foreign backup":    func(p *RestoreRehearsalPermit) { p.BackupName = "2026-10-01T00:00:00Z" },
		"bad member":        func(p *RestoreRehearsalPermit) { p.SourceMember = "source.example.internal" },
		"long window":       func(p *RestoreRehearsalPermit) { p.ValidUntil = now.Add(time.Minute) },
		"long base window": func(p *RestoreRehearsalPermit) {
			p.Kind, p.OplogSeconds, p.ValidUntil = "restore-base", 0, now.Add(5*time.Minute+time.Second)
		},
		"schema":      func(p *RestoreRehearsalPermit) { p.Schema = "HostPBMBackupProtectionV1" },
		"backup kind": func(p *RestoreRehearsalPermit) { p.Kind = "backup" },
	} {
		p := valid
		edit(&p)
		d, s := sign(p)
		if _, err := VerifyRestoreRehearsalPermit(public, d, s, now.Add(time.Second)); err == nil {
			t.Fatal("permit accepted", name)
		}
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyRestoreRehearsalPermit(other, d, s, now.Add(time.Second)); err == nil {
		t.Fatal("foreign key accepted")
	}
	if _, err := VerifyRestoreRehearsalPermit(public, d, s, now.Add(time.Minute)); err == nil {
		t.Fatal("expired permit accepted")
	}
}

func sha256HexBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestRestoreReceiptRejectsContradictoryRecoveryEvidence(t *testing.T) {
	restorePollInterval, resyncLimit = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { restorePollInterval, resyncLimit = 5*time.Second, 10*time.Minute })
	now := time.Now().UTC().Truncate(time.Second)
	name := "ctrldb-" + bson.NewObjectID().Hex()
	backup := hostmongo.BackupSnapshot{Name: name, LastWrite: hostmongo.Timestamp{Seconds: uint32(now.Add(-time.Hour).Unix()), Increment: 1}}
	for _, kind := range []string{"restore-base", "restore-pitr"} {
		t.Run(kind, func(t *testing.T) {
			point, fault := uint32(0), ""
			if kind == "restore-pitr" {
				point, fault = uint32(now.Add(-2*time.Minute).Unix()), "pitr"
			}
			permit, _ := restorePermitFixture(t, kind, now, name, point)
			got, err := rehearseRestore(context.Background(), restoreAuthorityFixture(permit, kind == "restore-pitr", ""), &fakeRestoreReader{now: now, backup: backup, fault: fault}, func() time.Time { return now })
			raw, _ := json.Marshal(got)
			if err != nil || permit.ValidateRestoreReceipt(raw, true) != nil {
				t.Fatal("valid fixture", err)
			}
			edits := map[string]func(*RestoreRehearsalReceipt){
				"nonterminal":   func(r *RestoreRehearsalReceipt) { r.Progress.Terminal = false },
				"wrong backup":  func(r *RestoreRehearsalReceipt) { r.Progress.Backup = "ctrldb-" + strings.Repeat("0", 24) },
				"wrong point":   func(r *RestoreRehearsalReceipt) { r.Progress.PITR++ },
				"before permit": func(r *RestoreRehearsalReceipt) { r.DispatchedAt = now.Add(-time.Second); r.RecoverySecs = 1 },
				"expired dispatch": func(r *RestoreRehearsalReceipt) {
					r.DispatchedAt = permit.Permit().ValidUntil
					r.CompletedAt = r.DispatchedAt
					r.Progress.ObservedAt = r.DispatchedAt
					r.Canaries.ObservedAt = r.DispatchedAt
				},
				"expired session": func(r *RestoreRehearsalReceipt) {
					r.CompletedAt = permit.Permit().Request.ExpiresAt
					r.RecoverySecs = int64(r.CompletedAt.Sub(r.DispatchedAt).Seconds())
				},
				"old progress":        func(r *RestoreRehearsalReceipt) { r.Progress.ObservedAt = now.Add(-time.Second) },
				"old canary read":     func(r *RestoreRehearsalReceipt) { r.Canaries.ObservedAt = now.Add(-time.Second) },
				"future canary read":  func(r *RestoreRehearsalReceipt) { r.Canaries.ObservedAt = now.Add(time.Second) },
				"canary text":         func(r *RestoreRehearsalReceipt) { r.Canaries.Newest = now.Format(time.RFC3339) },
				"missing observation": func(r *RestoreRehearsalReceipt) { r.Progress.ObservedAt = time.Time{} },
				"reason on success":   func(r *RestoreRehearsalReceipt) { r.Progress.Reason = "failed" },
			}
			if kind == "restore-base" {
				edits["resync not dispatched"] = func(r *RestoreRehearsalReceipt) { r.Resync.Dispatched = false }
				edits["resync not acknowledged"] = func(r *RestoreRehearsalReceipt) { r.Resync.Acknowledged = false }
			} else {
				edits["point before backup"] = func(r *RestoreRehearsalReceipt) { r.Backup.LastWrite.Seconds = point; r.Window.Backup = r.Backup }
			}
			for fault, edit := range edits {
				t.Run(fault, func(t *testing.T) {
					var changed RestoreRehearsalReceipt
					if json.Unmarshal(raw, &changed) != nil {
						t.Fatal("fixture decode")
					}
					edit(&changed)
					encoded, _ := json.Marshal(changed)
					if permit.ValidateRestoreReceipt(encoded, true) == nil {
						t.Fatal("contradictory receipt accepted")
					}
				})
			}
			// A restore may legitimately run longer than the dispatch permit.
			got.CompletedAt = now.Add(time.Minute)
			got.Progress.ObservedAt, got.Canaries.ObservedAt = got.CompletedAt, got.CompletedAt
			got.RecoverySecs = 60
			raw, _ = json.Marshal(got)
			if permit.ValidateRestoreReceipt(raw, true) != nil {
				t.Fatal("completed restore incorrectly required a fresh dispatch permit")
			}
		})
	}
}
