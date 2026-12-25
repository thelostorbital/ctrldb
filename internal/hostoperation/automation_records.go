// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

var automationRecordName = regexp.MustCompile(`^backup-([0-9]{8})\.(intent|result|completed)\.json$`)
var automationMetadataID = regexp.MustCompile(`^[0-9a-f]{24}$`)

type automationRecordSet struct {
	Digest        string
	CompletedRuns int
	LatestBackup  hostmongo.BackupSnapshot
}

// Observe every scheduled attempt, not just the newest one. PBM can receive a
// command before creating its operation lock, and can keep running after the
// dispatcher dies. A missing completion, failed/stalled attempt, partial file,
// foreign record or contradictory receipt prevents controller quiescence.
// Call only while holding automationGate, and bracket live PBM reads with two
// equal observations. These local receipts do not replace the live PBM check.
func observeCompletedAutomationRecords(root *os.Root, desired host.PBMStorageConfiguration, now time.Time) (automationRecordSet, error) {
	fail := func() (automationRecordSet, error) { return automationRecordSet{}, hostlock.ErrUnavailable }
	if root == nil || desired.SHA256() == "" || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	type digestEntry struct{ Name, SHA256 string }
	digests := []digestEntry{}
	graceDigest, err := observeCompletedGraceDispatches(root, now)
	if err != nil {
		return fail()
	}
	if graceDigest != "" {
		digests = append(digests, digestEntry{graceWorkerDirectory, graceDigest})
	}
	scheduleDigest, err := observeCompletedGraceScheduling(root, now)
	if err != nil {
		return fail()
	}
	if scheduleDigest != "" {
		digests = append(digests, digestEntry{"application-grace.schedule", scheduleDigest})
	}
	seal := func(count int, latest hostmongo.BackupSnapshot) (automationRecordSet, error) {
		raw, err := json.Marshal(digests)
		if err != nil {
			return fail()
		}
		sum := sha256.Sum256(raw)
		return automationRecordSet{hex.EncodeToString(sum[:]), count, latest}, nil
	}
	dir, err := openAutomationDirectory(root)
	if errors.Is(err, fs.ErrNotExist) {
		return seal(0, hostmongo.BackupSnapshot{})
	}
	if err != nil {
		return fail()
	}
	defer func() { _ = dir.Close() }()
	identity, err := dir.Stat(".")
	if err != nil {
		return fail()
	}
	handle, err := dir.Open(".")
	if err != nil {
		return fail()
	}
	entries, err := handle.ReadDir(16385)
	closeErr := handle.Close()
	if (err != nil && !errors.Is(err, io.EOF)) || closeErr != nil || len(entries) > 16384 {
		return fail()
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !automationRecordName.MatchString(entry.Name()) {
			return fail()
		}
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	records := make(map[string][]byte, len(names))
	days := map[string]bool{}
	for _, name := range names {
		raw, err := readEnrollmentFile(dir, name, 64<<10)
		if err != nil {
			return fail()
		}
		records[name] = raw
		days[name[7:15]] = true
		sum := sha256.Sum256(raw)
		digests = append(digests, digestEntry{name, hex.EncodeToString(sum[:])})
	}
	if len(records) != 3*len(days) {
		return fail()
	}
	latestDay := ""
	var latest hostmongo.BackupSnapshot
	for day := range days {
		prefix := "backup-" + day
		var intent scheduledBackupIntent
		var dispatch scheduledBackupDispatch
		var completed ScheduledBackupResult
		if !decodeAutomationRecord(records[prefix+".intent.json"], &intent) || !decodeAutomationRecord(records[prefix+".result.json"], &dispatch) || !decodeAutomationRecord(records[prefix+".completed.json"], &completed) || !completedScheduledAttempt(day, intent, dispatch, completed, desired, now) {
			return fail()
		}
		if latestDay == "" || completed.Completed.CompletedAt.After(latest.CompletedAt) || completed.Completed.CompletedAt.Equal(latest.CompletedAt) && day > latestDay {
			latestDay, latest = day, *completed.Completed
		}
	}
	after, err := root.Lstat(automationDirectory)
	if err != nil || !os.SameFile(identity, after) || after.Mode() != identity.Mode() {
		return fail()
	}
	return seal(len(days), latest)
}

func decodeAutomationRecord(raw []byte, value any) bool {
	if len(raw) == 0 || json.Unmarshal(raw, value) != nil {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}

func completedScheduledAttempt(day string, intent scheduledBackupIntent, dispatch scheduledBackupDispatch, completed ScheduledBackupResult, desired host.PBMStorageConfiguration, now time.Time) bool {
	date, err := time.Parse("20060102", day)
	if err != nil || date.Format("20060102") != day || date.After(now) || intent.Schema != "HostScheduledBackupIntentV1" || intent.Day != day || dispatch.Schema != "HostScheduledBackupDispatchV1" || dispatch.Day != day || completed.Schema != "HostScheduledBackupResultV1" || completed.Day != day || completed.Status != "completed" || completed.Completed == nil || completed.Published {
		return false
	}
	if intent.RecordedAt.IsZero() || intent.RecordedAt.Location() != time.UTC || intent.RecordedAt.After(now) || intent.RecordedAt.Before(date) || !intent.RecordedAt.Before(date.Add(24*time.Hour+2*time.Minute)) || !validBackupCommandIntent(intent.Intent, desired, intent.RecordedAt) || hostmongo.VerifyBackupCommandIntent(intent.Intent, desired) != nil {
		return false
	}
	if !automationMetadataID.MatchString(intent.Storage.ConfigID) || strings.Trim(intent.Storage.ConfigID, "0") == "" || !hashPattern.MatchString(intent.Storage.DocumentSHA256) || intent.Storage.ConfigurationSHA256 != desired.SHA256() || intent.Storage.Epoch.Seconds == 0 || int64(intent.Storage.Epoch.Seconds) > intent.Intent.Timestamp {
		return false
	}
	receipt := dispatch.Receipt
	if receipt.Intent != intent.Intent || !receipt.Dispatched || !receipt.Acknowledged || !receipt.ReadbackVerified || completed.Backup != intent.Intent.Backup {
		return false
	}
	b := completed.Completed
	if b.Name != completed.Backup.Name || b.OperationID != completed.Backup.OperationID || b.ConfigurationSHA256 != desired.SHA256() || !automationMetadataID.MatchString(b.MetadataID) || strings.Trim(b.MetadataID, "0") == "" || !hashPattern.MatchString(b.MetadataSHA256) || b.Size <= 0 || b.FirstWrite.Seconds == 0 || b.LastWrite.Seconds < b.FirstWrite.Seconds || b.LastWrite.Seconds == b.FirstWrite.Seconds && b.LastWrite.Increment < b.FirstWrite.Increment {
		return false
	}
	for _, at := range []time.Time{b.StartedAt, b.CompletedAt, b.ObservedAt} {
		if at.IsZero() || at.Location() != time.UTC || at.After(now) {
			return false
		}
	}
	return b.StartedAt.Unix() >= intent.Intent.Timestamp && !b.CompletedAt.Before(b.StartedAt) && !b.ObservedAt.Before(b.CompletedAt)
}
