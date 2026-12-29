// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestMaintenanceResumeHealthRequiresLiveController(t *testing.T) {
	for _, controller := range []*maintenanceResumeController{nil, {}} {
		receipt, err := controller.observeHealth(time.Now().UTC().Add(time.Second))
		if !errors.Is(err, errVMMaintenanceSession) || receipt.Schema != "" ||
			(controller != nil && (!controller.failed || controller.health != nil)) {
			t.Fatal("health accepted without live recovery custody")
		}
	}
}

func TestMaintenanceResumeHealthBindsHistoricalRecovery(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-5 * time.Minute)
	paused := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{
		ConfigID: strings.Repeat("1", 24), ConfigurationSHA256: strings.Repeat("a", 64),
		ManifestSHA256: strings.Repeat("b", 64), DocumentSHA256: strings.Repeat("c", 64),
		Epoch: hostmongo.Timestamp{Seconds: uint32(old.Unix()) - 1},
	}}
	drained := maintenanceDrainFixture(paused, "rs0", old)
	bridged := maintenanceBridgeFixture(drained, old.Add(time.Second))
	begun := hostoperation.MaintenanceResumeBegun{
		OperationID: "restart-test", BootID: "11111111-1111-1111-1111-111111111111",
		AuthorizationSHA256: strings.Repeat("d", 64), StopSealSHA256: strings.Repeat("e", 64),
	}
	request := strings.Repeat("f", 64)
	for _, fault := range []string{"none", "schema", "operation", "boot", "request", "seal", "authorization",
		"primary", "agent", "storage", "configured", "tls", "stale health", "future health", "future receipt",
		"enabled", "document", "epoch", "index", "bridge object", "original backup", "different window",
		"old observation", "clock regression", "health ordering", "receipt ordering", "stale", "before command"} {
		t.Run(fault, func(t *testing.T) {
			p := drained
			p.ObservedAt, p.Paused.Storage.ObservedAt = now, now
			p.Paused.Storage.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}
			p.Window.ObservedAt, p.Window.Backup.ObservedAt = now, now
			p.Window.ClusterTime = p.Paused.Storage.ClusterTime
			input := bridged
			input.Window = p.Window
			input.Bridge.ObservedAt, input.Bridge.Backup.ObservedAt = now, now
			r := hostoperation.MaintenanceResumeHealth{
				Schema: "HostMaintenanceResumeHealthV1", OperationID: begun.OperationID, BootID: begun.BootID,
				RequestSHA256: request, StopSealSHA256: begun.StopSealSHA256, Paused: p, RecoveryInput: input, RecordedAt: now,
				Health: hostoperation.DatabaseHealthObservation{
					Schema: "HostDatabaseHealthV1", AuthorizationSHA256: begun.AuthorizationSHA256,
					PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true,
					ObservedAt: now.Add(-time.Millisecond), EffectiveTLSExpiresAt: now.Add(time.Hour),
				},
			}
			started, at := now.Add(-time.Second), now
			switch fault {
			case "schema":
				r.Schema = "other"
			case "operation":
				r.OperationID += "-other"
			case "boot":
				r.BootID = "22222222-2222-2222-2222-222222222222"
			case "request":
				r.RequestSHA256 = strings.Repeat("a", 64)
			case "seal":
				r.StopSealSHA256 = strings.Repeat("a", 64)
			case "authorization":
				r.Health.AuthorizationSHA256 = strings.Repeat("a", 64)
			case "primary":
				r.Health.PrimaryAvailable = false
			case "agent":
				r.Health.PBMAgentAvailable = false
			case "storage":
				r.Health.PBMStorageReachable = false
			case "configured":
				r.Health.PBMStorageConfigured = false
			case "tls":
				r.Health.EffectiveTLSExpiresAt = now
			case "stale health":
				started = now.Add(-time.Minute)
				r.Health.ObservedAt = now.Add(-31 * time.Second)
			case "future health":
				r.Health.ObservedAt = now.Add(time.Nanosecond)
			case "future receipt":
				r.RecordedAt = now.Add(time.Nanosecond)
			case "enabled":
				r.Paused.Paused.Enabled = true
			case "document":
				r.Paused.Paused.Storage.DocumentSHA256 = strings.Repeat("f", 64)
			case "epoch":
				r.Paused.Paused.Storage.Epoch.Increment++
			case "index":
				r.Paused.Window.IndexSHA256 = strings.Repeat("f", 64)
				r.RecoveryInput.Window = r.Paused.Window
			case "bridge object":
				r.RecoveryInput.Bridge.MetadataSHA256 = strings.Repeat("a", 64)
			case "original backup":
				r.RecoveryInput.Completed.ObservedAt = r.RecoveryInput.Completed.ObservedAt.Add(-time.Millisecond)
			case "different window":
				r.RecoveryInput.Window.ClusterTime.Increment++
			case "old observation":
				r.Paused.ObservedAt = old
			case "clock regression":
				r.Paused.Paused.Storage.ClusterTime = drained.Paused.Storage.ClusterTime
			case "health ordering":
				r.Health.ObservedAt = now.Add(-time.Millisecond)
				r.Paused.Window.ObservedAt = now.Add(-2 * time.Millisecond)
				r.Paused.Window.Backup.ObservedAt = r.Paused.Window.ObservedAt
				r.RecoveryInput.Window = r.Paused.Window
			case "receipt ordering":
				r.RecordedAt = now.Add(-time.Millisecond)
			case "stale":
				at = now.Add(31 * time.Second)
			case "before command":
				started = now.Add(time.Nanosecond)
			}
			if got := validMaintenanceResumeHealth(r, begun, request, drained, bridged, "rs0", started, at); got != (fault == "none") {
				t.Fatalf("health decision %v for %s", got, fault)
			}
		})
	}
}
