// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func completedAutomationFixture(t *testing.T, root *os.Root, desired host.PBMStorageConfiguration, at time.Time) (scheduledBackupIntent, scheduledBackupDispatch, ScheduledBackupResult) {
	t.Helper()
	at = at.UTC().Truncate(time.Second)
	day := at.Format("20060102")
	receipt := testBackupReceipt(PBMBackupPermit{Request: PBMStorageProtectionRequest{ConfigurationSHA256: desired.SHA256()}, ObservedAt: at})
	storage := hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: desired.SHA256(), Epoch: hostmongo.Timestamp{Seconds: uint32(at.Unix() - 30), Increment: 1}}
	intent := scheduledBackupIntent{"HostScheduledBackupIntentV1", day, storage, receipt.Intent, at.Add(time.Second)}
	dispatch := scheduledBackupDispatch{"HostScheduledBackupDispatchV1", day, receipt}
	snapshot := &hostmongo.BackupSnapshot{MetadataID: strings.Repeat("2", 24), Name: receipt.Intent.Backup.Name, OperationID: receipt.Intent.Backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: desired.SHA256(), FirstWrite: hostmongo.Timestamp{Seconds: uint32(at.Unix() + 2), Increment: 1}, LastWrite: hostmongo.Timestamp{Seconds: uint32(at.Unix() + 3), Increment: 1}, Size: 100, StartedAt: at.Add(2 * time.Second), CompletedAt: at.Add(10 * time.Second), ObservedAt: at.Add(11 * time.Second)}
	completed := ScheduledBackupResult{Schema: "HostScheduledBackupResultV1", Day: day, Status: "completed", Backup: receipt.Intent.Backup, Completed: snapshot}
	if prepareAutomationDirectory(root) != nil {
		t.Fatal("directory")
	}
	a := scheduledBackupAuthority{root: root, day: day}
	for _, record := range []struct {
		suffix string
		value  any
	}{{"intent", intent}, {"result", dispatch}, {"completed", completed}} {
		if err := a.writeRecord(record.suffix, record.value); err != nil {
			t.Fatal(err)
		}
	}
	return intent, dispatch, completed
}

func automationRecordsDesired(t *testing.T) host.PBMStorageConfiguration {
	t.Helper()
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	return desired
}

func TestCompletedAutomationRecordsAreReadOnlyAndIncludeEveryAttempt(t *testing.T) {
	desired := automationRecordsDesired(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	now := time.Now().UTC()
	empty, err := observeCompletedAutomationRecords(root, desired, now)
	if err != nil || empty.CompletedRuns != 0 || empty.LatestBackup != (hostmongo.BackupSnapshot{}) || !hashPattern.MatchString(empty.Digest) {
		t.Fatal("empty ledger", err)
	}
	if _, err := root.Lstat(automationDirectory); !os.IsNotExist(err) {
		t.Fatal("read created automation directory")
	}
	_, _, newest := completedAutomationFixture(t, root, desired, now.Add(-time.Hour))
	completedAutomationFixture(t, root, desired, now.Add(-25*time.Hour))
	complete, err := observeCompletedAutomationRecords(root, desired, now)
	if err != nil || complete.CompletedRuns != 2 || complete.Digest == empty.Digest || complete.LatestBackup != *newest.Completed {
		t.Fatal("completed attempts", err)
	}
	again, err := observeCompletedAutomationRecords(root, desired, now)
	if err != nil || again != complete {
		t.Fatal("nondeterministic ledger")
	}
	old := "backup-" + now.Add(-25*time.Hour).Format("20060102") + ".completed.json"
	olderRaw, err := root.ReadFile(automationDirectory + "/" + old)
	if err != nil {
		t.Fatal(err)
	}
	var older ScheduledBackupResult
	if !decodeAutomationRecord(olderRaw, &older) || older.Completed == nil {
		t.Fatal("older completion fixture")
	}
	older.Completed.CompletedAt = now.Add(-30 * time.Minute)
	older.Completed.ObservedAt = now.Add(-20 * time.Minute)
	changed, err := json.Marshal(older)
	if err != nil || root.WriteFile(automationDirectory+"/"+old, changed, 0600) != nil {
		t.Fatal("later completion fixture", err)
	}
	later, err := observeCompletedAutomationRecords(root, desired, now)
	if err != nil || later.LatestBackup != *older.Completed {
		t.Fatal("scheduled date selected over later completed backup", err)
	}
	if err := root.Remove(automationDirectory + "/" + old); err != nil {
		t.Fatal(err)
	}
	if result, err := observeCompletedAutomationRecords(root, desired, now); err == nil || result != (automationRecordSet{}) {
		t.Fatal("older incomplete attempt hidden by newest completion")
	}
}

func TestCompletedAutomationRecordsRefuseUncertainOrChangedHistory(t *testing.T) {
	desired := automationRecordsDesired(t)
	for _, fault := range []string{"intent-only", "dispatch-only", "no-ack", "wrong-intent", "wrong-backup", "wrong-config", "future-completion", "before-start", "metadata-id", "zero-size", "published", "failed-record", "unknown-file", "unknown-field", "duplicate", "trailing", "symlink", "permissions", "directory-symlink"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			now := time.Now().UTC()
			at := now.Add(-time.Hour)
			intent, dispatch, completed := completedAutomationFixture(t, root, desired, at)
			prefix := automationDirectory + "/backup-" + intent.Day
			write := func(path string, value any) {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "intent-only":
				_ = root.Remove(prefix + ".result.json")
				_ = root.Remove(prefix + ".completed.json")
			case "dispatch-only":
				_ = root.Remove(prefix + ".intent.json")
			case "no-ack":
				dispatch.Receipt.Acknowledged = false
				write(prefix+".result.json", dispatch)
			case "wrong-intent":
				dispatch.Receipt.Intent.Timestamp--
				write(prefix+".result.json", dispatch)
			case "wrong-backup":
				completed.Backup.Name = "foreign"
				write(prefix+".completed.json", completed)
			case "wrong-config":
				completed.Completed.ConfigurationSHA256 = strings.Repeat("f", 64)
				write(prefix+".completed.json", completed)
			case "future-completion":
				completed.Completed.CompletedAt = now.Add(time.Hour)
				write(prefix+".completed.json", completed)
			case "before-start":
				completed.Completed.CompletedAt = at.Add(-time.Minute)
				write(prefix+".completed.json", completed)
			case "metadata-id":
				completed.Completed.MetadataID = "unknown"
				write(prefix+".completed.json", completed)
			case "zero-size":
				completed.Completed.Size = 0
				write(prefix+".completed.json", completed)
			case "published":
				completed.Published = true
				write(prefix+".completed.json", completed)
			case "failed-record":
				write(prefix+".failed.json", completed)
			case "unknown-file":
				write(automationDirectory+"/unknown.json", completed)
			case "unknown-field", "duplicate", "trailing":
				raw, _ := json.Marshal(intent)
				if fault == "unknown-field" {
					raw = append([]byte(`{"unknown":true,`), raw[1:]...)
				}
				if fault == "duplicate" {
					raw = bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"foreign","schema":`), 1)
				}
				if fault == "trailing" {
					raw = append(raw, ' ')
				}
				if err := root.WriteFile(prefix+".intent.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				_ = root.Remove(prefix + ".intent.json")
				if err := root.Symlink("backup-"+intent.Day+".result.json", prefix+".intent.json"); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := root.Chmod(prefix+".intent.json", 0644); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				if err := root.Rename(automationDirectory, "original-automation"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("original-automation", automationDirectory); err != nil {
					t.Fatal(err)
				}
			}
			if result, err := observeCompletedAutomationRecords(root, desired, now); err == nil || result != (automationRecordSet{}) {
				t.Fatal("unsafe completed ledger", err)
			}
		})
	}
}
