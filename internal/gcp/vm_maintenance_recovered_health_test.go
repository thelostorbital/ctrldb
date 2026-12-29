// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestMaintenanceRecoveredHealthRequiresNewCoverage(t *testing.T) {
	now := time.Now().UTC()
	hash := strings.Repeat("a", 64)
	drained := maintenanceDrainFixture(hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{
		ConfigID: strings.Repeat("1", 24), ConfigurationSHA256: hash, ManifestSHA256: hash,
		DocumentSHA256: strings.Repeat("b", 64), Epoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 20},
	}}, "rs0", now.Add(-10*time.Second))
	input := maintenanceBridgeFixture(drained, now.Add(-9*time.Second))
	prior := hostoperation.MaintenanceResumeHealth{OperationID: "restart-test",
		BootID: "11111111-1111-1111-1111-111111111111", RecoveryInput: input,
		Health: hostoperation.DatabaseHealthObservation{AuthorizationSHA256: hash, EffectiveTLSExpiresAt: now.Add(time.Hour)}}
	resumed := drained.Paused
	resumed.Enabled = true
	resumed.Storage.DocumentSHA256 = strings.Repeat("c", 64)
	resumed.Storage.Epoch = hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 1}
	resumed.Storage.ClusterTime = resumed.Storage.Epoch
	resumed.Storage.ObservedAt = now.Add(-time.Second)
	for _, fault := range []string{"none", "operation", "boot", "request", "outcome", "authorization", "primary", "agent", "storage health",
		"configured", "tls drift", "tls expiry", "document", "epoch", "config", "storage clock", "old coverage", "old chunks", "old bytes",
		"foreign backup", "foreign bridge", "foreign replica", "health before command", "future", "stale", "window order", "bridge order", "storage order"} {
		t.Run(fault, func(t *testing.T) {
			window := input.Window
			window.ObservedAt, window.Backup.ObservedAt = now, now
			window.End, window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}, hostmongo.Timestamp{Seconds: uint32(now.Unix())}
			window.Chunks, window.Bytes, window.IndexSHA256 = 2, 200, strings.Repeat("d", 64)
			bridge := input.Bridge
			bridge.ObservedAt, bridge.Backup.ObservedAt = now, now
			storage := resumed.Storage
			storage.ObservedAt, storage.ClusterTime = now, window.ClusterTime
			h := hostoperation.DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: hash,
				PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true,
				ObservedAt: now, EffectiveTLSExpiresAt: prior.Health.EffectiveTLSExpiresAt}
			r := hostoperation.MaintenanceRecoveredHealth{Schema: "HostMaintenanceRecoveredHealthV1", OperationID: prior.OperationID,
				BootID: prior.BootID, RequestSHA256: hash, PITROutcomeSHA256: hash, Health: h, Storage: storage, Window: window, Bridge: bridge, RecordedAt: now}
			started, at := now.Add(-time.Millisecond), now
			switch fault {
			case "operation":
				r.OperationID += "-other"
			case "boot":
				r.BootID = "22222222-2222-2222-2222-222222222222"
			case "request":
				r.RequestSHA256 = strings.Repeat("b", 64)
			case "outcome":
				r.PITROutcomeSHA256 = strings.Repeat("0", 64)
			case "authorization":
				r.Health.AuthorizationSHA256 = strings.Repeat("b", 64)
			case "primary":
				r.Health.PrimaryAvailable = false
			case "agent":
				r.Health.PBMAgentAvailable = false
			case "storage health":
				r.Health.PBMStorageReachable = false
			case "configured":
				r.Health.PBMStorageConfigured = false
			case "tls drift":
				r.Health.EffectiveTLSExpiresAt = r.Health.EffectiveTLSExpiresAt.Add(time.Second)
			case "tls expiry":
				r.Health.EffectiveTLSExpiresAt = now
			case "document":
				r.Storage.DocumentSHA256 = drained.Paused.Storage.DocumentSHA256
			case "epoch":
				r.Storage.Epoch = drained.Paused.Storage.Epoch
			case "config":
				r.Storage.ConfigurationSHA256 = strings.Repeat("b", 64)
			case "storage clock":
				r.Storage.ClusterTime = resumed.Storage.ClusterTime
			case "old coverage":
				r.Window.End = input.Window.End
			case "old chunks":
				r.Window.Chunks = 0
			case "old bytes":
				r.Window.Bytes = 99
			case "foreign backup":
				r.Window.Backup.MetadataSHA256 = strings.Repeat("b", 64)
			case "foreign bridge":
				r.Bridge.MetadataSHA256 = strings.Repeat("b", 64)
			case "foreign replica":
				r.Window.ReplicaSet = "other"
			case "health before command":
				r.Health.ObservedAt = started.Add(-time.Nanosecond)
			case "future":
				r.RecordedAt = now.Add(time.Nanosecond)
			case "stale":
				at = now.Add(31 * time.Second)
			case "window order":
				r.Window.ObservedAt = now.Add(-time.Nanosecond)
				r.Window.Backup.ObservedAt = r.Window.ObservedAt
			case "bridge order":
				r.Bridge.ObservedAt = now.Add(-time.Nanosecond)
				r.Bridge.Backup.ObservedAt = r.Bridge.ObservedAt
			case "storage order":
				r.Storage.ObservedAt = now.Add(-time.Nanosecond)
			}
			if validMaintenanceRecoveredHealth(r, prior, resumed, hash, started, at) != (fault == "none") {
				t.Fatal("incorrect recovered-health decision", fault)
			}
		})
	}
}

func TestMaintenanceRecoveredProbeNeedsLiveCustody(t *testing.T) {
	for _, s := range []*maintenanceResumeController{nil, {}} {
		pending, err := s.observeRecoveredHealth(time.Now().UTC())
		if err == nil || pending || (s != nil && (!s.failed || s.recovered != nil || s.recoveredProbes != 0)) {
			t.Fatal("probe accepted without custody")
		}
	}
}
