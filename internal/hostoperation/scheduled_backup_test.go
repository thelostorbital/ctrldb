// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

type scheduledReaderFixture struct {
	desired     host.PBMStorageConfiguration
	fault       string
	storage     hostmongo.PBMStorageSnapshot
	dispatches  int
	observed    int
	statuses    []string
	recheckFail bool
	afterIntent bool
}

func (f *scheduledReaderFixture) ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error) {
	s := f.storage
	if f.fault == "storage drift" && f.afterIntent {
		s.Epoch.Seconds++
	}
	return s, nil
}
func (f *scheduledReaderFixture) CheckAvailability(_ context.Context, epoch hostmongo.Timestamp) error {
	if f.fault == "busy" || epoch != f.storage.Epoch {
		return errors.New("lock held")
	}
	return nil
}
func (f *scheduledReaderFixture) Recheck(context.Context) error {
	if f.recheckFail {
		return errors.New("files changed")
	}
	return nil
}

// Dispatch drives the authority in hostmongo.DispatchPBMBackup's order.
func (f *scheduledReaderFixture) Dispatch(ctx context.Context, a hostmongo.BackupDispatchAuthority) (r hostmongo.BackupDispatchReceipt, err error) {
	f.dispatches++
	id := "0123456789abcdef01234567"
	r.Intent = hostmongo.BackupCommandIntent{Backup: hostmongo.BackupIdentity{Name: "ctrldb-" + id, OperationID: id}, DocumentSHA256: strings.Repeat("d", 64), ConfigurationSHA256: f.desired.SHA256(), Timestamp: time.Now().UTC().Unix()}
	if a.BeforeBackupCommand(ctx, r.Intent) != nil {
		return hostmongo.BackupDispatchReceipt{Intent: r.Intent}, errors.New("refused")
	}
	f.afterIntent = true
	if a.RevalidateBackupCommand(ctx, r.Intent) != nil {
		return hostmongo.BackupDispatchReceipt{Intent: r.Intent}, errors.New("refused")
	}
	r.Dispatched = true
	defer func() {
		if a.RecordBackupCommand(ctx, r) != nil {
			err = errors.New("unrecorded")
		}
	}()
	if f.fault == "lost acknowledgement" {
		return r, errors.New("lost")
	}
	r.Acknowledged, r.ReadbackVerified = true, true
	return r, a.RevalidateBackupCommand(ctx, r.Intent)
}
func (f *scheduledReaderFixture) ObserveProgress(_ context.Context, b hostmongo.BackupIdentity) (hostmongo.BackupProgress, error) {
	status := "done"
	if f.observed < len(f.statuses) {
		status = f.statuses[f.observed]
	}
	f.observed++
	if status == "read error" {
		return hostmongo.BackupProgress{}, errors.New("unavailable")
	}
	return hostmongo.BackupProgress{Backup: b, Status: status, ObservedAt: time.Now().UTC()}, nil
}
func (f *scheduledReaderFixture) ObserveBackup(_ context.Context, b hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error) {
	return hostmongo.BackupSnapshot{Name: b.Name, OperationID: b.OperationID, ConfigurationSHA256: f.desired.SHA256(), CompletedAt: time.Now().UTC()}, nil
}

func TestScheduledBackupDispatchesOncePerDayAndNeverRetries(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	storage := hostmongo.PBMStorageSnapshot{ConfigID: "0123456789abcdef01234567", DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: desired.SHA256(), Epoch: hostmongo.Timestamp{Seconds: 100, Increment: 1}}
	cases := map[string]struct {
		statuses []string
		status   string
		records  []string
		ok       bool
	}{
		"completed":            {[]string{"starting", "running", "dumpDone", "done"}, "completed", []string{"intent", "result", "completed"}, true},
		"failed":               {[]string{"running", "error"}, "failed", []string{"intent", "result", "failed"}, false},
		"canceled":             {[]string{"canceled"}, "failed", []string{"intent", "result", "failed"}, false},
		"read error":           {[]string{"read error"}, "stalled", []string{"intent", "result", "stalled"}, false},
		"unknown status":       {[]string{"resyncing"}, "stalled", []string{"intent", "result", "stalled"}, false},
		"busy":                 {nil, "refused", nil, false},
		"storage drift":        {nil, "uncertain", []string{"intent"}, false},
		"lost acknowledgement": {nil, "uncertain", []string{"intent", "result"}, false},
		"changed files":        {nil, "refused", nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			reader := &scheduledReaderFixture{desired: desired, fault: name, storage: storage, statuses: c.statuses, recheckFail: name == "changed files"}
			now := time.Now().UTC()
			result, err := runScheduledBackup(context.Background(), root, desired, reader, now, time.Millisecond, time.Minute)
			if (err == nil) != c.ok || result.Status != c.status || reader.dispatches != 1 && name != "changed files" && name != "busy" {
				t.Fatal("outcome", err, result.Status, reader.dispatches)
			}
			day := now.Format("20060102")
			for _, suffix := range []string{"intent", "result", "completed", "failed", "stalled"} {
				_, statErr := root.Lstat("automation/backup-" + day + "." + suffix + ".json")
				want := false
				for _, r := range c.records {
					want = want || r == suffix
				}
				if (statErr == nil) != want {
					t.Fatal("record presence", suffix, statErr)
				}
			}
			// A second run the same day never dispatches again, whatever happened.
			again := &scheduledReaderFixture{desired: desired, storage: storage}
			second, err := runScheduledBackup(context.Background(), root, desired, again, now, time.Millisecond, time.Minute)
			if len(c.records) > 0 && (err != nil || second.Status != "already-attempted" || again.dispatches != 0) {
				t.Fatal("same-day redispatch", err, second.Status, again.dispatches)
			}
		})
	}
}

func TestScheduledBackupStallsOnUnobservedCommand(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, _ := host.RenderProvisionedPBMStorage(input.configuration)
	storage := hostmongo.PBMStorageSnapshot{ConfigurationSHA256: desired.SHA256(), Epoch: hostmongo.Timestamp{Seconds: 100, Increment: 1}}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	statuses := make([]string, 1000)
	for i := range statuses {
		statuses[i] = "not-observed"
	}
	reader := &scheduledReaderFixture{desired: desired, storage: storage, statuses: statuses}
	// The run limit bounds an unobserved command well before PBM's own limits.
	result, err := runScheduledBackup(context.Background(), root, desired, reader, time.Now().UTC(), time.Millisecond, 50*time.Millisecond)
	if err == nil || result.Status != "stalled" || reader.dispatches != 1 {
		t.Fatal("unobserved command reported", err, result.Status)
	}
}

func TestBackupOutcomeSeriesReportsFailure(t *testing.T) {
	now := time.Now().UTC()
	for _, ok := range []bool{true, false} {
		values := seriesValues(backupOutcomeSeries(bootIdentityFixture(), ok, now))
		want := 1 - indicator(ok)
		if len(values) != 3 || values["backup_last_exit"] != want || values["automation_last_exit/"+BackupUnitLabel] != want || values["automation_heartbeat/"+BackupUnitLabel] != 1 {
			t.Fatal("backup outcome series", values)
		}
	}
}

func TestLatestBackupRunReadsNewestStrictIntent(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	now := time.Now().UTC()
	if at, err := latestBackupRun(root, now); err != nil || !at.IsZero() {
		t.Fatal("no automation directory must mean no run", at, err)
	}
	if prepareAutomationDirectory(root) != nil {
		t.Fatal("automation directory")
	}
	write := func(day string, at time.Time, schema string) {
		if err := writeStageRecord(root, "automation/backup-"+day+".intent.json", scheduledBackupIntent{Schema: schema, Day: day, RecordedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	write("20261004", now.Add(-50*time.Hour), "HostScheduledBackupIntentV1")
	write("20261005", now.Add(-26*time.Hour), "HostScheduledBackupIntentV1")
	if err := root.WriteFile("automation/backup-20261005.failed.json", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if at, err := latestBackupRun(root, now); err != nil || !at.Equal(now.Add(-26*time.Hour)) {
		t.Fatal("newest run", at, err)
	}
	write("20261006", now.Add(time.Hour), "HostScheduledBackupIntentV1")
	if _, err := latestBackupRun(root, now); err == nil {
		t.Fatal("future run time accepted as recent")
	}
	if err := root.Remove("automation/backup-20261006.intent.json"); err != nil {
		t.Fatal(err)
	}
	write("20261006", now, "OtherSchema")
	if _, err := latestBackupRun(root, now); err == nil {
		t.Fatal("foreign record accepted")
	}
}
