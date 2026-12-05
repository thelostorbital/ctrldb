// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"testing"
	"time"
)

func growthMonthlyWorkloadFixture(t *testing.T) (*diskGrowthSource, growthMonthlyWorkload, time.Time, time.Time) {
	t.Helper()
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	growthOriginalSecretRecords(t, source)
	growthOriginalRouterRecords(t, source)
	if _, err := source.originalSecrets(); err != nil {
		t.Fatal(err)
	}
	if _, err := source.originalRouter(); err != nil {
		t.Fatal(err)
	}
	u, month := growthMonthlyWorkloadForSource(t, source, now)
	return source, u, month, now
}
func growthMonthlyWorkloadForSource(t *testing.T, source *diskGrowthSource, now time.Time) (growthMonthlyWorkload, time.Time) {
	t.Helper()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	replicas, err := source.plan.InitialDeploymentVersionReplicas(approvedAt(source.approval))
	if err != nil {
		t.Fatal(err)
	}
	u := growthMonthlyWorkload{
		Storage:   map[string]pricing.RegionalStandardStorageUsage{},
		Backup:    growthBackupUsage{StartingHomeBytes: 10, StartingDRBytes: 20, BaseBackupCount: 2, BytesPerBaseBackup: 100, PITRBytes: 30, OtherNewBytes: 40},
		CopyBytes: 270, InternetBytes: 100,
		Restore:  RestoreComputeUsage{Runs: 1, ComputeSecondsPerRun: 3600, DiskSecondsPerRun: 7200},
		Services: growthServiceUsage{Protection: pricing.ProtectionServiceUsage{Seconds: seconds, ActiveVersionReplicas: replicas}, Monitoring: pricing.MonitoringUsage{Seconds: seconds}},
		Network:  growthNetworkUsage{Logs: pricing.NetworkLogUsage{Seconds: seconds}, NAT: pricing.PublicNATUsage{Seconds: seconds, AssignedVMs: 2, ExternalIPs: 1, OutboundBytes: 100}},
		Archive:  pricing.RegionalArchiveUsage{Seconds: seconds},
		Transfer: growthTransferUsage{Seconds: seconds, Routes: []provision.ComputeTransferRoute{{Source: "us-central1", Destination: "us-east1", Bytes: 1}, {Source: "us-east1", Destination: "us-central1", Bytes: 2}}},
	}
	u.Backup.BaseBackupCount = seconds / 86400
	u.CopyBytes = u.Backup.BaseBackupCount*u.Backup.BytesPerBaseBackup + u.Backup.PITRBytes + u.Backup.OtherNewBytes
	profiles, err := source.plan.StorageProfiles(approvedAt(source.approval))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		u.Storage[p.ResourceID] = pricing.RegionalStandardStorageUsage{Seconds: seconds}
	}
	u.Storage["backup"] = pricing.RegionalStandardStorageUsage{Seconds: seconds, LiveBytes: u.CopyBytes, NoncurrentBytes: 5, SoftDeletedBytes: 5, ClassAOperations: u.Backup.BaseBackupCount + 2}
	u.Storage["dr-backup"] = pricing.RegionalStandardStorageUsage{Seconds: seconds, LiveBytes: u.CopyBytes, NoncurrentBytes: 10, SoftDeletedBytes: 10, ClassAOperations: u.Backup.BaseBackupCount + 2}
	return u, month
}
func TestGrowthMonthlyWorkloadRejectsCrossComponentUndercoverage(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	good, err := checkGrowthMonthlyWorkload(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		CompleteWorkloadCoverage bool
		Workload                 growthMonthlyWorkload
		BackupGrowthForecast     json.RawMessage
		StorageForecast          json.RawMessage
	}
	if json.Unmarshal(good.JSON(), &receipt) != nil || receipt.CompleteWorkloadCoverage || receipt.Workload.CopyBytes != u.CopyBytes || len(receipt.BackupGrowthForecast) == 0 || len(receipt.StorageForecast) == 0 {
		t.Fatal("lost forecast or overclaimed coverage")
	}
	raw := good.JSON()
	raw[0] = 0
	if !json.Valid(good.JSON()) {
		t.Fatal("alias")
	}
	for _, fault := range []string{"scheduled backups", "missing PITR", "copy", "home capacity", "DR capacity", "home writes", "DR writes", "internet", "NAT VMs", "restore tail", "restore invalid", "backup overflow", "starting overflow", "missing bucket", "service interval", "monitoring interval", "network interval", "NAT interval", "archive interval", "transfer interval", "escrow floor", "nil source", "month"} {
		t.Run(fault, func(t *testing.T) {
			v := u
			v.Storage = map[string]pricing.RegionalStandardStorageUsage{}
			for k, b := range u.Storage {
				v.Storage[k] = b
			}
			s := source
			m := month
			switch fault {
			case "scheduled backups":
				v.Backup.BaseBackupCount--
			case "missing PITR":
				v.Backup.PITRBytes = 0
			case "copy":
				v.CopyBytes--
			case "home capacity":
				b := v.Storage["backup"]
				b.SoftDeletedBytes--
				v.Storage["backup"] = b
			case "DR capacity":
				b := v.Storage["dr-backup"]
				b.NoncurrentBytes--
				v.Storage["dr-backup"] = b
			case "home writes":
				b := v.Storage["backup"]
				b.ClassAOperations--
				v.Storage["backup"] = b
			case "DR writes":
				b := v.Storage["dr-backup"]
				b.ClassAOperations--
				v.Storage["dr-backup"] = b
			case "internet":
				v.InternetBytes--
			case "NAT VMs":
				v.Network.NAT.AssignedVMs = 1
			case "restore tail":
				v.Restore.ComputeSecondsPerRun = v.Network.NAT.Seconds + 1
				v.Restore.DiskSecondsPerRun = v.Restore.ComputeSecondsPerRun
			case "restore invalid":
				v.Restore.DiskSecondsPerRun = 1
			case "backup overflow":
				v.Backup.BytesPerBaseBackup = math.MaxInt64
			case "starting overflow":
				v.Backup.StartingDRBytes = math.MaxInt64
			case "missing bucket":
				delete(v.Storage, "backup")
			case "service interval":
				v.Services.Protection.Seconds--
			case "monitoring interval":
				v.Services.Monitoring.Seconds--
			case "network interval":
				v.Network.Logs.Seconds--
			case "NAT interval":
				v.Network.NAT.Seconds--
			case "archive interval":
				v.Archive.Seconds--
			case "transfer interval":
				v.Transfer.Seconds--
			case "escrow floor":
				v.Services.Protection.ActiveVersionReplicas--
			case "nil source":
				s = nil
			case "month":
				m = m.AddDate(0, 1, 0)
			}
			if result, e := checkGrowthMonthlyWorkload(s, v, m, now); e == nil || result.JSON() != nil {
				t.Fatal("inconsistent workload accepted")
			}
		})
	}
	reversed := u
	reversed.Transfer.Routes = []provision.ComputeTransferRoute{u.Transfer.Routes[1], u.Transfer.Routes[0]}
	canonical, err := checkGrowthMonthlyWorkload(source, reversed, month, now)
	if err != nil || !bytes.Equal(canonical.JSON(), good.JSON()) {
		t.Fatal("noncanonical routes", err)
	}
	// More explicit retained capacity and traffic are allowed without granting
	// deletion credit or pretending that the assumptions are measured inventory.
	b := u.Storage["backup"]
	b.SoftDeletedBytes++
	u.Storage["backup"] = b
	u.CopyBytes++
	u.InternetBytes++
	larger, err := checkGrowthMonthlyWorkload(source, u, month, now)
	if err != nil || bytes.Equal(larger.JSON(), good.JSON()) {
		t.Fatal("changed assumptions lost", err)
	}
	saved := larger.JSON()
	u.Transfer.Routes[0].Bytes++
	if !bytes.Equal(larger.JSON(), saved) {
		t.Fatal("receipt changed after input mutation")
	}
}
