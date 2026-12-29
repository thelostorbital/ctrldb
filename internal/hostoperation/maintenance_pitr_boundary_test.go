// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func protectedPauseFixture(t *testing.T) (maintenancePauseOutcomeRecord, maintenanceDrainRecord, maintenanceBridgeRecord, maintenanceBytesRecord, hostmongo.PBMPITRDrainObservation, hostmongo.PITRBridge, string, string, time.Time) {
	t.Helper()
	s, _, _, bytes := bytesJournalFixture(t)
	var pause maintenancePauseOutcomeRecord
	var drain maintenanceDrainRecord
	var bridge maintenanceBridgeRecord
	if !decodeAutomationRecord(s.pauseFiles[1].data, &pause) || !decodeAutomationRecord(s.drainFile.data, &drain) || !decodeAutomationRecord(s.bridgeFile.data, &bridge) {
		t.Fatal("invalid protected pause fixture")
	}
	now := bytes.RecordedAt.Add(5 * time.Second)
	current := drain.Observation
	current.Paused.Storage.ObservedAt = now.Add(-3 * time.Second)
	current.Paused.Storage.ClusterTime.Seconds = uint32(now.Unix())
	current.Window.ObservedAt = now.Add(-2 * time.Second)
	current.Window.Backup.ObservedAt = current.Window.ObservedAt
	current.Window.ClusterTime.Seconds = uint32(now.Unix())
	current.ObservedAt = now.Add(-2 * time.Second)
	currentBridge := bridge.Input.Bridge
	currentBridge.ObservedAt = now.Add(-time.Second)
	currentBridge.Backup.ObservedAt = currentBridge.ObservedAt
	return pause, drain, bridge, bytes, current, currentBridge, s.backupBucket, s.backupPrefix, now
}

func TestMaintenancePITRStopBoundaryRequiresUnchangedFreshProtection(t *testing.T) {
	for _, fault := range []string{"none", "resumed", "changed-config", "changed-epoch", "changed-index", "missing-chunk", "changed-end", "foreign-bridge", "changed-bridge-bytes", "stale-receipt", "wrong-bucket", "wrong-prefix", "wrong-replica", "old-native-read", "regressed-cluster", "future-read"} {
		t.Run(fault, func(t *testing.T) {
			pause, drain, bridge, bytes, current, currentBridge, bucket, prefix, now := protectedPauseFixture(t)
			switch fault {
			case "resumed":
				current.Paused.Enabled = true
			case "changed-config":
				current.Paused.Storage.DocumentSHA256 = maintenanceDigest([]byte("changed"))
			case "changed-epoch":
				current.Paused.Storage.Epoch.Seconds++
			case "changed-index":
				current.Window.IndexSHA256 = maintenanceDigest([]byte("changed"))
			case "missing-chunk":
				current.Window.Chunks--
			case "changed-end":
				current.Window.End.Seconds++
			case "foreign-bridge":
				currentBridge.File = "foreign.oplog.s2"
			case "changed-bridge-bytes":
				currentBridge.Size++
			case "stale-receipt":
				now = bytes.Receipt.ValidUntil
			case "wrong-bucket":
				bucket = "foreign-bucket"
			case "wrong-prefix":
				prefix = "foreign-prefix"
			case "wrong-replica":
				current.Window.ReplicaSet = "other"
			case "old-native-read":
				current.Window.ObservedAt = bytes.RecordedAt.Add(-time.Second)
				current.Window.Backup.ObservedAt = current.Window.ObservedAt
			case "regressed-cluster":
				current.Paused.Storage.ClusterTime.Seconds = 1
			case "future-read":
				current.ObservedAt = now.Add(time.Second)
			}
			valid := maintenancePITRContinuity(pause, drain, bridge, bytes, current, currentBridge, bucket, prefix, current.Window.ReplicaSet, now)
			if valid != (fault == "none") {
				t.Fatal("incorrect protected pause decision", fault, valid)
			}
		})
	}
}

func TestMaintenancePITRStopBoundaryBracketsBridgeWithSecondDrain(t *testing.T) {
	for _, fault := range []string{"none", "resumed", "changed-index", "missing-chunk", "changed-document", "old-second-read", "regressed-cluster", "regressed-window-clock", "bridge-before-first-drain", "foreign-backup"} {
		t.Run(fault, func(t *testing.T) {
			_, drain, _, _, before, bridge, _, _, now := protectedPauseFixture(t)
			after := before
			after.Paused.Storage.ObservedAt = now.Add(time.Second)
			after.Paused.Storage.ClusterTime.Seconds = uint32(now.Add(2 * time.Second).Unix())
			after.Window.ObservedAt = now.Add(time.Second)
			after.Window.Backup.ObservedAt = after.Window.ObservedAt
			after.Window.ClusterTime.Seconds = uint32(now.Add(2 * time.Second).Unix())
			after.ObservedAt = now.Add(2 * time.Second)
			switch fault {
			case "resumed":
				after.Paused.Enabled = true
			case "changed-index":
				after.Window.IndexSHA256 = maintenanceDigest([]byte("changed"))
			case "missing-chunk":
				after.Window.Chunks--
			case "changed-document":
				after.Paused.Storage.DocumentSHA256 = maintenanceDigest([]byte("changed"))
			case "old-second-read":
				after.Window.ObservedAt = bridge.ObservedAt.Add(-time.Second)
				after.Window.Backup.ObservedAt = after.Window.ObservedAt
			case "regressed-cluster":
				after.Paused.Storage.ClusterTime.Seconds = 1
			case "regressed-window-clock":
				after.Window.ClusterTime.Seconds = 1
			case "bridge-before-first-drain":
				bridge.ObservedAt = before.ObservedAt.Add(-time.Second)
			case "foreign-backup":
				after.Window.Backup.MetadataSHA256 = maintenanceDigest([]byte("foreign"))
			}
			valid := maintenancePITRDrainBracket(before, after, bridge, drain.Completed, "rs0", now.Add(2*time.Second))
			if valid != (fault == "none") {
				t.Fatal("incorrect second drain decision", fault, valid)
			}
		})
	}
}

func TestMaintenancePITRStopBoundaryRefusesMissingSessionEvidence(t *testing.T) {
	s, root, dir, bytes := bytesJournalFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceBytesName, bytes)
	if err != nil {
		t.Fatal(err)
	}
	s.bytesFile = file
	if s.checkJournal() != nil {
		t.Fatal("invalid byte fixture")
	}
	if s.recheckPITRStopBoundary(context.Background()) == nil || !s.failed || noMaintenanceFence(root) {
		t.Fatal("missing enrolled database escaped fenced stop boundary")
	}
	if current, err := dir.Lstat(maintenanceBytesName); err != nil || !os.SameFile(file.identity, current) {
		t.Fatal("failed read removed or replaced the byte receipt", err)
	}
}
