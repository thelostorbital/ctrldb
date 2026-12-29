// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func maintenanceDrainFixture(paused hostmongo.PBMPITRMaintenanceState, replica string, now time.Time) hostmongo.PBMPITRDrainObservation {
	clock := uint32(now.Unix())
	current := paused
	current.Storage.ClusterTime = hostmongo.Timestamp{Seconds: clock}
	current.Storage.ObservedAt = now
	backup := hostmongo.BackupSnapshot{
		MetadataID: strings.Repeat("2", 24), OperationID: strings.Repeat("3", 24), Name: "ctrldb-" + strings.Repeat("3", 24),
		MetadataSHA256: strings.Repeat("d", 64), ConfigurationSHA256: paused.Storage.ConfigurationSHA256,
		FirstWrite: hostmongo.Timestamp{Seconds: clock - 10}, LastWrite: hostmongo.Timestamp{Seconds: clock - 5}, Size: 100,
		StartedAt: now.Add(-10 * time.Second), CompletedAt: now.Add(-5 * time.Second), ObservedAt: now,
	}
	return hostmongo.PBMPITRDrainObservation{Paused: current, Window: hostmongo.PITRWindow{Backup: backup, ReplicaSet: replica,
		Chunks: 1, Bytes: 100, End: hostmongo.Timestamp{Seconds: clock}, IndexSHA256: strings.Repeat("e", 64),
		ClusterTime: hostmongo.Timestamp{Seconds: clock}, ObservedAt: now}, ObservedAt: now}
}

func TestMaintenanceDrainReceiptBindsPauseAndIndex(t *testing.T) {
	now := time.Now().UTC()
	paused := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{
		ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("c", 64), ConfigurationSHA256: strings.Repeat("a", 64),
		ManifestSHA256: strings.Repeat("b", 64), Epoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 1},
		ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 1}, ObservedAt: now.Add(-time.Second)}}
	for _, fault := range []string{"none", "enabled", "configuration", "manifest", "config ID", "document", "epoch", "replica", "metadata ID", "backup identity", "backup configuration", "backup time", "backup observed", "empty index", "oversized index", "bytes", "index hash", "end before pause", "clock before end", "future clock", "stale", "future observation", "before command", "before pause"} {
		t.Run(fault, func(t *testing.T) {
			o := maintenanceDrainFixture(paused, "rs0", now)
			started, at := now.Add(-time.Millisecond), now
			switch fault {
			case "enabled":
				o.Paused.Enabled = true
			case "configuration":
				o.Paused.Storage.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "manifest":
				o.Paused.Storage.ManifestSHA256 = strings.Repeat("f", 64)
			case "config ID":
				o.Paused.Storage.ConfigID = strings.Repeat("2", 24)
			case "document":
				o.Paused.Storage.DocumentSHA256 = strings.Repeat("f", 64)
			case "epoch":
				o.Paused.Storage.Epoch.Seconds++
			case "replica":
				o.Window.ReplicaSet = "other"
			case "metadata ID":
				o.Window.Backup.MetadataID = strings.Repeat("0", 24)
			case "backup identity":
				o.Window.Backup.OperationID = strings.Repeat("4", 24)
			case "backup configuration":
				o.Window.Backup.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "backup time":
				o.Window.Backup.CompletedAt = now.Add(time.Second)
			case "backup observed":
				o.Window.Backup.ObservedAt = now.Add(-time.Millisecond)
			case "empty index":
				o.Window.Chunks = 0
			case "oversized index":
				o.Window.Chunks = 4097
			case "bytes":
				o.Window.Bytes = 0
			case "index hash":
				o.Window.IndexSHA256 = ""
			case "end before pause":
				o.Window.End.Seconds = paused.Storage.Epoch.Seconds - 1
			case "clock before end":
				o.Window.ClusterTime.Seconds--
			case "future clock":
				o.Window.ClusterTime.Seconds += 31
				o.Paused.Storage.ClusterTime = o.Window.ClusterTime
			case "stale":
				at = now.Add(31 * time.Second)
			case "future observation":
				o.ObservedAt = now.Add(time.Nanosecond)
			case "before command":
				started = now.Add(time.Nanosecond)
			case "before pause":
				o.Window.ObservedAt = paused.Storage.ObservedAt.Add(-time.Nanosecond)
				o.Window.Backup.ObservedAt = o.Window.ObservedAt
			}
			if validMaintenanceDrainReceipt(o, paused, "rs0", started, at) != (fault == "none") {
				t.Fatal("incorrect drain receipt decision")
			}
		})
	}
}
