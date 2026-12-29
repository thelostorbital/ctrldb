// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errScheduledBackup = errors.New("scheduled backup refused, failed or uncertain; preserve records and investigate; it is never retried")

// ScheduledBackupResult is the terminal local outcome of one timer run.
type ScheduledBackupResult struct {
	Schema    string                    `json:"schema"`
	Day       string                    `json:"day"`
	Status    string                    `json:"status"`
	Backup    hostmongo.BackupIdentity  `json:"backup"`
	Completed *hostmongo.BackupSnapshot `json:"completed,omitempty"`
	Published bool                      `json:"published"`
}

const automationDirectory = "automation"

type scheduledBackupIntent struct {
	Schema     string                        `json:"schema"`
	Day        string                        `json:"day"`
	Storage    hostmongo.PBMStorageSnapshot  `json:"storage"`
	Intent     hostmongo.BackupCommandIntent `json:"intent"`
	RecordedAt time.Time                     `json:"recordedAt"`
}

type scheduledBackupDispatch struct {
	Schema  string                          `json:"schema"`
	Day     string                          `json:"day"`
	Receipt hostmongo.BackupDispatchReceipt `json:"receipt"`
}

var backupIntentName = regexp.MustCompile(`^backup-[0-9]{8}\.intent\.json$`)

// latestBackupRun returns when the newest scheduled run recorded its intent,
// or the zero time when none has. Records are never trusted beyond their own
// strict shape and a recorded time that is not in the future.
func latestBackupRun(root *os.Root, now time.Time) (time.Time, error) {
	dir, err := root.OpenRoot(automationDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, errScheduledBackup
	}
	defer func() { _ = dir.Close() }()
	handle, err := dir.Open(".")
	if err != nil {
		return time.Time{}, errScheduledBackup
	}
	entries, err := handle.ReadDir(16385)
	closeErr := handle.Close()
	if (err != nil && !errors.Is(err, io.EOF)) || closeErr != nil || len(entries) > 16384 {
		return time.Time{}, errScheduledBackup
	}
	newest := ""
	for _, entry := range entries {
		if entry.Type().IsRegular() && backupIntentName.MatchString(entry.Name()) && entry.Name() > newest {
			newest = entry.Name()
		}
	}
	if newest == "" {
		return time.Time{}, nil
	}
	file, err := dir.Open(newest)
	if err != nil {
		return time.Time{}, errScheduledBackup
	}
	raw, err := io.ReadAll(io.LimitReader(file, 64<<10))
	closeErr = file.Close()
	var record scheduledBackupIntent
	if err != nil || closeErr != nil || json.Unmarshal(raw, &record) != nil || record.Schema != "HostScheduledBackupIntentV1" || "backup-"+record.Day+".intent.json" != newest || record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC || record.RecordedAt.After(now) {
		return time.Time{}, errScheduledBackup
	}
	return record.RecordedAt, nil
}

// scheduledBackupReader is the read-only PBM surface the follower uses.
type scheduledBackupReader interface {
	ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error)
	CheckAvailability(context.Context, hostmongo.Timestamp) error
	Dispatch(context.Context, hostmongo.BackupDispatchAuthority) (hostmongo.BackupDispatchReceipt, error)
	ObserveProgress(context.Context, hostmongo.BackupIdentity) (hostmongo.BackupProgress, error)
	ObserveBackup(context.Context, hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error)
	Recheck(context.Context) error
}

type enrolledBackupReader struct{ d *enrolledDatabase }

func (r enrolledBackupReader) ObservePBMStorage(ctx context.Context) (hostmongo.PBMStorageSnapshot, error) {
	return hostmongo.ObservePBMStorage(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired)
}
func (r enrolledBackupReader) CheckAvailability(ctx context.Context, epoch hostmongo.Timestamp) error {
	return hostmongo.CheckBackupAvailability(ctx, r.d.id, r.d.ca, r.d.password, epoch)
}
func (r enrolledBackupReader) Dispatch(ctx context.Context, a hostmongo.BackupDispatchAuthority) (receipt hostmongo.BackupDispatchReceipt, err error) {
	guard, err := beginAutomationDispatch(ctx, r.d)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if guard.gate.close() != nil {
			err = errScheduledBackup
		}
	}()
	return hostmongo.DispatchPBMBackup(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired, guardedBackupAuthority{guard, a})
}
func (r enrolledBackupReader) ObserveProgress(ctx context.Context, b hostmongo.BackupIdentity) (hostmongo.BackupProgress, error) {
	return hostmongo.ObservePBMBackupProgress(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired, b)
}
func (r enrolledBackupReader) ObserveBackup(ctx context.Context, b hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error) {
	return hostmongo.ObservePBMBackup(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired, b)
}
func (r enrolledBackupReader) Recheck(ctx context.Context) error {
	if r.d.recheck(ctx) != nil || currentBootAuthorized(r.d.root, r.d.activation, r.d.proof) != nil {
		return errScheduledBackup
	}
	return nil
}

// scheduledBackupAuthority admits one dispatch per UTC day. The create-only
// intent record is the once-per-day guard; it is never removed or replaced.
type scheduledBackupAuthority struct {
	root     *os.Root
	day      string
	desired  host.PBMStorageConfiguration
	reader   scheduledBackupReader
	storage  hostmongo.PBMStorageSnapshot
	intent   *hostmongo.BackupCommandIntent
	result   *hostmongo.BackupDispatchReceipt
	admitted bool
}

func (a *scheduledBackupAuthority) record(suffix string) string {
	return automationDirectory + "/backup-" + a.day + "." + suffix + ".json"
}

func (a *scheduledBackupAuthority) revalidate(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || a.reader.Recheck(ctx) != nil {
		return errScheduledBackup
	}
	current, err := a.reader.ObservePBMStorage(ctx)
	if err != nil || current.ConfigID != a.storage.ConfigID || current.DocumentSHA256 != a.storage.DocumentSHA256 || current.Epoch != a.storage.Epoch || current.ConfigurationSHA256 != a.desired.SHA256() {
		return errScheduledBackup
	}
	return nil
}

func (a *scheduledBackupAuthority) BeforeBackupCommand(ctx context.Context, intent hostmongo.BackupCommandIntent) error {
	if a.intent != nil || !validBackupCommandIntent(intent, a.desired, walltime.Now()) || a.revalidate(ctx) != nil || a.reader.CheckAvailability(ctx, a.storage.Epoch) != nil {
		return errScheduledBackup
	}
	if a.writeRecord("intent", scheduledBackupIntent{"HostScheduledBackupIntentV1", a.day, a.storage, intent, walltime.Now()}) != nil {
		return errScheduledBackup
	}
	copy := intent
	a.intent = &copy
	return nil
}

func (a *scheduledBackupAuthority) RevalidateBackupCommand(ctx context.Context, intent hostmongo.BackupCommandIntent) error {
	if a.intent == nil || *a.intent != intent || a.revalidate(ctx) != nil {
		return errScheduledBackup
	}
	if !a.admitted {
		if a.reader.CheckAvailability(ctx, a.storage.Epoch) != nil {
			return errScheduledBackup
		}
		a.admitted = true
	}
	return nil
}

// RecordBackupCommand preserves even an unacknowledged dispatch exactly once.
func (a *scheduledBackupAuthority) RecordBackupCommand(_ context.Context, receipt hostmongo.BackupDispatchReceipt) error {
	if a.intent == nil || a.result != nil || receipt.Intent != *a.intent || !receipt.Dispatched || receipt.ReadbackVerified && !receipt.Acknowledged {
		return errScheduledBackup
	}
	if a.writeRecord("result", scheduledBackupDispatch{"HostScheduledBackupDispatchV1", a.day, receipt}) != nil {
		return errScheduledBackup
	}
	copy := receipt
	a.result = &copy
	return nil
}

var _ hostmongo.BackupDispatchAuthority = (*scheduledBackupAuthority)(nil)

// prepareAutomationDirectory creates or verifies the root-only record directory.
func prepareAutomationDirectory(root *os.Root) error {
	if root == nil {
		return errScheduledBackup
	}
	if err := root.Mkdir(automationDirectory, 0700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return errScheduledBackup
		}
	} else if syncRoot(root) != nil {
		return errScheduledBackup
	}
	child, err := openAutomationDirectory(root)
	if err != nil {
		return errScheduledBackup
	}
	return child.Close()
}

func openAutomationDirectory(root *os.Root) (*os.Root, error) {
	if root == nil {
		return nil, errScheduledBackup
	}
	info, err := root.Lstat(automationDirectory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errScheduledBackup
	}
	child, err := root.OpenRoot(automationDirectory)
	if err != nil {
		return nil, errScheduledBackup
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hostfs.RootOwnedByCurrentUser(child) {
		_ = child.Close()
		return nil, errScheduledBackup
	}
	return child, nil
}

// Sync the directory that actually contains the record. Syncing only the stack
// root cannot establish durability of an entry in its automation subdirectory.
func (a *scheduledBackupAuthority) writeRecord(suffix string, record any) error {
	child, err := openAutomationDirectory(a.root)
	if err != nil {
		return errScheduledBackup
	}
	defer func() { _ = child.Close() }()
	return writeStageRecord(child, "backup-"+a.day+"."+suffix+".json", record)
}

// runScheduledBackup dispatches at most one backup per UTC day and follows it
// to a terminal PBM state. Missing, failed, canceled or stalled work is
// recorded and reported, never retried, cleaned up or replaced.
func runScheduledBackup(ctx context.Context, root *os.Root, desired host.PBMStorageConfiguration, reader scheduledBackupReader, now time.Time, interval, limit time.Duration) (ScheduledBackupResult, error) {
	day := now.UTC().Format("20060102")
	result := ScheduledBackupResult{Schema: "HostScheduledBackupResultV1", Day: day, Status: "refused"}
	if ctx == nil || ctx.Err() != nil || root == nil || reader == nil || interval <= 0 || limit <= 0 || prepareAutomationDirectory(root) != nil {
		return result, errScheduledBackup
	}
	a := &scheduledBackupAuthority{root: root, day: day, desired: desired, reader: reader}
	if _, err := root.Lstat(a.record("intent")); err == nil {
		// Today's single attempt already exists; its records are authoritative.
		result.Status = "already-attempted"
		return result, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return result, errScheduledBackup
	}
	storage, err := reader.ObservePBMStorage(ctx)
	if err != nil || storage.ConfigurationSHA256 != desired.SHA256() {
		return result, errScheduledBackup
	}
	a.storage = storage
	receipt, err := reader.Dispatch(ctx, a)
	if a.intent != nil {
		result.Backup = a.intent.Backup
		result.Status = "uncertain"
	}
	if err != nil || a.result == nil || *a.result != receipt || !receipt.Acknowledged || !receipt.ReadbackVerified {
		return result, errScheduledBackup
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	finish := func(status string, completed *hostmongo.BackupSnapshot) (ScheduledBackupResult, error) {
		result.Status, result.Completed = status, completed
		if a.writeRecord(status, result) != nil || status != "completed" {
			return result, errScheduledBackup
		}
		return result, nil
	}
	unseen := time.Time{}
	for {
		progress, err := reader.ObserveProgress(ctx, receipt.Intent.Backup)
		if err != nil || ctx.Err() != nil {
			return finish("stalled", nil)
		}
		switch progress.Status {
		case "done":
			completed, err := reader.ObserveBackup(ctx, receipt.Intent.Backup)
			if err != nil || completed.ConfigurationSHA256 != desired.SHA256() {
				return finish("stalled", nil)
			}
			return finish("completed", &completed)
		case "error", "canceled":
			return finish("failed", nil)
		case "not-observed":
			if unseen.IsZero() {
				unseen = time.Now()
			} else if time.Since(unseen) > 5*time.Minute {
				return finish("stalled", nil)
			}
		case "starting", "running", "dumpDone":
			unseen = time.Time{}
		default:
			return finish("stalled", nil)
		}
		select {
		case <-ctx.Done():
			return finish("stalled", nil)
		case <-time.After(interval):
		}
	}
}

func backupOutcomeSeries(r BootResourceIdentity, ok bool, now time.Time) []monitoringSeries {
	return []monitoringSeries{
		newSeries(r, "backup_last_exit", nil, 1-indicator(ok), now),
		newSeries(r, "automation_heartbeat", map[string]string{"unit": BackupUnitLabel}, 1, now),
		newSeries(r, "automation_last_exit", map[string]string{"unit": BackupUnitLabel}, 1-indicator(ok), now),
	}
}

// publishSeriesAs writes one series set as the grant's attached account.
func publishSeriesAs(ctx context.Context, metadata, api *http.Client, r BootResourceIdentity, series []monitoringSeries) error {
	if !r.valid() {
		return errMonitoringPublish
	}
	token, err := readEscrowToken(ctx, metadata, r.ServiceAccount, r.ProjectNumber)
	if err != nil {
		return errMonitoringPublish
	}
	return writeSeries(ctx, api, token, r.Project, series)
}

// RunEnrolledScheduledBackup is the backup timer's only operation. It requires
// the installed normal-operation grant and publishes the outcome even when the
// backup fails, so delivered alerts do not depend on this process succeeding.
func RunEnrolledScheduledBackup(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (ScheduledBackupResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return ScheduledBackupResult{}, errScheduledBackup
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Hour)
	defer cancel()
	openCtx, stop := context.WithTimeout(ctx, 45*time.Second)
	d, err := openEnrolledDatabase(openCtx, root, releaseKey, version, pin)
	stop()
	if err != nil {
		return ScheduledBackupResult{}, errScheduledBackup
	}
	defer d.close()
	result, runErr := runScheduledBackup(ctx, root, d.desired, enrolledBackupReader{d}, walltime.Now(), 15*time.Second, 3*time.Hour)
	if result.Status == "already-attempted" {
		return result, runErr
	}
	metadata := metadataClient()
	defer metadata.CloseIdleConnections()
	publishCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	result.Published = publishSeriesAs(publishCtx, metadata, escrowAPIClient(), d.proof.Configuration().Resources, backupOutcomeSeries(d.proof.Configuration().Resources, runErr == nil, walltime.Now())) == nil
	return result, runErr
}
