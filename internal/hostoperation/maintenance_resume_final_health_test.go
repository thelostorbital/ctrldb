// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestMaintenanceRecoveredHealthWaitsForNewEpochCoverage(t *testing.T) {
	_, _, _, bridge := bridgeJournalFixture(t)
	input := bridge.Input
	now := time.Now().UTC()
	epoch := hostmongo.Timestamp{Seconds: uint32(now.Unix() - 2)}
	window := input.Window
	window.ObservedAt = now.Add(-time.Second)
	window.Backup.ObservedAt = window.ObservedAt
	window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}
	pending, err := recoveredWindowState(input, epoch, window, "rs0", now)
	if err != nil || !pending {
		t.Fatal("old protected window was not pending", err)
	}
	window.End = epoch
	window.Chunks++
	window.Bytes += 10
	pending, err = recoveredWindowState(input, epoch, window, "rs0", now)
	if err != nil || pending {
		t.Fatal("contiguous coverage through new epoch refused", err)
	}
	for _, mutate := range []func(*hostmongo.PITRWindow){
		func(w *hostmongo.PITRWindow) { w.Backup.MetadataSHA256 = "foreign" },
		func(w *hostmongo.PITRWindow) { w.Backup.OperationID = "foreign" },
		func(w *hostmongo.PITRWindow) { w.ReplicaSet = "foreign" },
		func(w *hostmongo.PITRWindow) { w.Chunks = input.Window.Chunks - 1 },
		func(w *hostmongo.PITRWindow) { w.Bytes = input.Window.Bytes - 1 },
		func(w *hostmongo.PITRWindow) { w.End.Seconds = input.Window.End.Seconds - 1 },
		func(w *hostmongo.PITRWindow) { w.ClusterTime.Seconds = epoch.Seconds - 1 },
		func(w *hostmongo.PITRWindow) { w.ObservedAt = now.Add(-time.Minute) },
		func(w *hostmongo.PITRWindow) { w.IndexSHA256 = "foreign" },
	} {
		bad := window
		mutate(&bad)
		if pending, err := recoveredWindowState(input, epoch, bad, "rs0", now); err == nil || pending {
			t.Fatal("invalid recovery metadata treated as pending or ready")
		}
	}
}

func TestMaintenanceRecoveredHealthPinsEnabledConfiguration(t *testing.T) {
	_, _, _, pause, _ := pauseJournalFixture(t)
	original := pause.Intent.Previous.Storage
	now := time.Now().UTC()
	original.ObservedAt = now.Add(-time.Hour)
	current := original
	current.ObservedAt = now
	current.ClusterTime.Increment++
	if !matchesResumedStorage(original, current, now) {
		t.Fatal("fresh same configuration refused")
	}
	for _, mutate := range []func(*hostmongo.PBMStorageSnapshot){
		func(s *hostmongo.PBMStorageSnapshot) { s.ConfigID = "foreign" },
		func(s *hostmongo.PBMStorageSnapshot) { s.DocumentSHA256 = "foreign" },
		func(s *hostmongo.PBMStorageSnapshot) { s.ConfigurationSHA256 = "foreign" },
		func(s *hostmongo.PBMStorageSnapshot) { s.ManifestSHA256 = "foreign" },
		func(s *hostmongo.PBMStorageSnapshot) { s.Epoch.Increment++ },
		func(s *hostmongo.PBMStorageSnapshot) { s.ClusterTime.Seconds-- },
		func(s *hostmongo.PBMStorageSnapshot) { s.ObservedAt = now.Add(-time.Minute) },
		func(s *hostmongo.PBMStorageSnapshot) { s.ObservedAt = now.Add(time.Second) },
	} {
		bad := current
		mutate(&bad)
		if matchesResumedStorage(original, bad, now) {
			t.Fatal("configuration drift or stale observation accepted")
		}
	}
}

func TestMaintenanceRecoveredHealthRequiresLiveCustody(t *testing.T) {
	s, _, _ := resumeRecoveryFixture(t)
	result, pending, err := s.observeRecoveredHealth(context.Background())
	if err == nil || pending || result.Schema != "" || !s.failed || len(s.journal.records) != 9 || noMaintenanceFence(s.root) {
		t.Fatal("missing native custody obtained recovered health")
	}
}
