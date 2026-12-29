// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func maintenanceBridgeFixture(drained hostmongo.PBMPITRDrainObservation, now time.Time) hostoperation.PITRVerificationInput {
	original := drained.Window.Backup
	original.ObservedAt = drained.Window.ObservedAt.Add(-time.Second)
	window := drained.Window
	window.ObservedAt, window.Backup.ObservedAt = now, now
	window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}
	start, end := original.LastWrite, window.End
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	file := fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", window.ReplicaSet, first.Format("20060102"), first.Format("20060102150405"), start.Increment, last.Format("20060102150405"), end.Increment)
	bridge := hostmongo.PITRBridge{Backup: window.Backup, Found: true, MetadataID: strings.Repeat("4", 24), MetadataSHA256: strings.Repeat("f", 64), File: file, Start: start, End: end, Size: window.Bytes, ObservedAt: now}
	return hostoperation.PITRVerificationInput{Completed: original, Bridge: bridge, Window: window}
}

func TestMaintenanceBridgeReceiptBindsOriginalBackupAndDrainedIndex(t *testing.T) {
	now := time.Now().UTC()
	paused := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigurationSHA256: strings.Repeat("a", 64)}}
	drained := maintenanceDrainFixture(paused, "rs0", now.Add(-time.Second))
	for _, fault := range []string{"none", "foreign backup", "original not earlier", "original before completion", "not found", "replica", "index", "chunks", "bytes", "end", "bridge size", "bridge file", "bridge metadata", "old window", "future bridge", "stale", "zero start", "backward clock"} {
		t.Run(fault, func(t *testing.T) {
			input := maintenanceBridgeFixture(drained, now)
			started, at := now.Add(-time.Millisecond), now
			prior := drained
			switch fault {
			case "foreign backup":
				input.Completed.MetadataSHA256 = strings.Repeat("b", 64)
				input.Window.Backup.MetadataSHA256 = input.Completed.MetadataSHA256
				input.Bridge.Backup.MetadataSHA256 = input.Completed.MetadataSHA256
			case "original not earlier":
				input.Completed.ObservedAt = drained.Window.ObservedAt
			case "original before completion":
				input.Completed.ObservedAt = input.Completed.CompletedAt.Add(-time.Nanosecond)
			case "not found":
				input.Bridge.Found = false
			case "replica":
				input.Window.ReplicaSet = "other"
			case "index":
				input.Window.IndexSHA256 = strings.Repeat("b", 64)
			case "chunks":
				input.Window.Chunks++
			case "bytes":
				input.Window.Bytes++
			case "end":
				input.Window.End.Increment++
			case "bridge size":
				input.Bridge.Size++
			case "bridge file":
				input.Bridge.File += "/other"
			case "bridge metadata":
				input.Bridge.MetadataID = strings.Repeat("0", 24)
			case "old window":
				input.Window.ObservedAt = started.Add(-time.Nanosecond)
				input.Window.Backup.ObservedAt = input.Window.ObservedAt
			case "future bridge":
				input.Bridge.ObservedAt = now.Add(time.Nanosecond)
				input.Bridge.Backup.ObservedAt = input.Bridge.ObservedAt
			case "stale":
				at = now.Add(31 * time.Second)
			case "zero start":
				started = time.Time{}
			case "backward clock":
				prior.Window.ClusterTime.Seconds = input.Window.ClusterTime.Seconds + 1
			}
			if validMaintenanceBridgeReceipt(input, prior, "rs0", started, at) != (fault == "none") {
				t.Fatal("incorrect bridge receipt decision")
			}
		})
	}
}
