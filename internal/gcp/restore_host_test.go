// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestRestorePITRTargetIsAfterTheBackupAndInsideTheCopiedWindow(t *testing.T) {
	receipt := func(last, end uint32, window bool) hostoperation.RestoreRehearsalReceipt {
		r := hostoperation.RestoreRehearsalReceipt{Backup: hostmongo.BackupSnapshot{LastWrite: hostmongo.Timestamp{Seconds: last}}}
		if window {
			r.Window = &hostmongo.PITRWindow{End: hostmongo.Timestamp{Seconds: end}}
		}
		return r
	}
	for _, c := range []struct {
		last, end uint32
		window    bool
		want      uint32
		ok        bool
	}{
		{1000, 2000, true, 1940, true},
		// A window shorter than a minute past the backup targets its end.
		{1000, 1030, true, 1030, true},
		{1000, 1000, true, 0, false},
		{1000, 900, true, 0, false},
		{1000, 2000, false, 0, false},
	} {
		got, err := restorePITRTarget(receipt(c.last, c.end, c.window))
		if (err == nil) != c.ok || got != c.want || (c.ok && got <= c.last) {
			t.Fatal("point-in-time target", c, got, err)
		}
	}
}

func TestRestoreCopyProtectionDurableDigest(t *testing.T) {
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(path, 0700) != nil {
		t.Fatal("private directory")
	}
	dir, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	j := &deploymentWriteJournalFiles{directory: dir, directoryInfo: info, prefix: "restore-host-session-op-1111111111111111", records: map[string]deploymentLockJournalFile{}}
	s := &restoreHostSession{env: &restoreHostEnvironment{target: restoreTargetState{Copied: []RestoreObject{{Bucket: "example-restore", Name: "backup/file", Generation: "123", Size: "42", CRC32C: "AAAAAA=="}}}}, access: &deploymentHostInstaller{journal: j}}
	bucket := json.RawMessage(`{"name":"example-restore","generation":"456"}`)
	digest, err := s.recordCopyProtection(bucket)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(j.path("storage-admit-protection"))
	if err != nil || backupHash(raw) != digest || !j.unchanged() {
		t.Fatal("digest preimage not durably retained", err)
	}
	want, _ := json.Marshal(restoreCopyProtection{"RestoreCopyProtectionV1", bucket, s.env.target.Copied})
	if !bytes.Equal(raw, want) {
		t.Fatal("record does not bind the observed bucket and copied generations")
	}
	if next, err := s.recordCopyProtection(json.RawMessage(`{"name":"different"}`)); err == nil || next != "" {
		t.Fatal("existing protection record was reusable")
	}
	after, err := os.ReadFile(j.path("storage-admit-protection"))
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("original evidence changed", err)
	}
	for i, step := range hostoperation.PBMStorageSteps()[1:] {
		s.storageStep = i + 1
		next, err := s.recordCopyProtection(bucket)
		stepRaw, readErr := os.ReadFile(j.path("storage-" + step + "-protection"))
		if err != nil || readErr != nil || next != digest || !bytes.Equal(stepRaw, raw) || !j.unchanged() {
			t.Fatal("step did not retain independent protection", step, err, readErr)
		}
	}
	s.storageStep = len(hostoperation.PBMStorageSteps())
	if next, err := s.recordCopyProtection(bucket); err == nil || next != "" {
		t.Fatal("completed storage admitted another observation")
	}
	if err := os.WriteFile(j.path("storage-admit-protection"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if j.unchanged() {
		t.Fatal("protection tampering escaped session journal checks")
	}
}

func TestRestoreCopyProtectionRequiresJournal(t *testing.T) {
	for _, access := range []*deploymentHostInstaller{nil, {}} {
		s := &restoreHostSession{access: access}
		if digest, err := s.recordCopyProtection(json.RawMessage(`{}`)); err == nil || digest != "" {
			t.Fatal("missing durable custody returned a permit digest")
		}
	}
}
