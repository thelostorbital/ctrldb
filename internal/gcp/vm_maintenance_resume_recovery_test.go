// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func TestMaintenanceResumeRecoveryPinsOriginalGenerations(t *testing.T) {
	now := time.Now().UTC()
	hash := strings.Repeat("a", 64)
	drained := maintenanceDrainFixture(hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigurationSHA256: hash}}, "rs0", now.Add(-time.Second))
	input := maintenanceBridgeFixture(drained, now)
	health := hostoperation.MaintenanceResumeHealth{Schema: "HostMaintenanceResumeHealthV1", OperationID: "restart-test",
		BootID: "11111111-1111-1111-1111-111111111111", RecoveryInput: input, RecordedAt: now}
	healthRaw, _ := json.Marshal(health)
	binding := maintenanceResumeRecoveryBinding{hash, hash, hash, hash, "example-backup-bucket", "backup/", now.Add(time.Hour)}
	pitr := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: input.SHA256(),
		Bucket: binding.bucket, Object: binding.prefix + input.Bridge.File, BucketDescriptorSHA256: hash, BucketSettingsSHA256: hash,
		Generation: "123", Metageneration: "1", Size: input.Bridge.Size, DecodedSize: input.Bridge.Size, CRC32C: "AAAAAA==", SHA256: hash,
		ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	pitrRaw, _ := json.Marshal(pitr)
	route := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: hash,
		InputSHA256: input.SHA256(), ByteReceiptSHA256: backupHash(pitrRaw), HomeRouteSHA256: hash,
		SelectedPairsSHA256: hash, VerifiedPairsSHA256: hash, Objects: input.Window.Chunks + 3, DownloadedBytes: 1000,
		ObservedAt: now, CompletedAt: now, ValidUntil: pitr.ValidUntil}
	boundary := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: hash,
		ApprovalSHA256: hash, RecoverySHA256: hash, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash,
		ComputeSHA256: hash, CostComparisonSHA256: hash, ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
	prior, priorRoute := pitr, route
	prior.InputSHA256 = strings.Repeat("b", 64)
	prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil = now.Add(-10*time.Minute), now.Add(-10*time.Minute), now.Add(-9*time.Minute)
	priorRoute.ObservedAt, priorRoute.CompletedAt, priorRoute.ValidUntil = prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil
	for _, fault := range []string{"none", "schema", "operation", "boot", "request", "health hash", "bucket", "generation",
		"metageneration", "bytes", "settings", "selected pairs", "verified pairs", "object count", "download count",
		"route history", "route byte binding", "approval", "recovery", "PITR before health", "route before bytes",
		"boundary before route", "route deadline", "review deadline", "expired", "old health"} {
		t.Run(fault, func(t *testing.T) {
			r := hostoperation.MaintenanceResumeRecovery{Schema: "HostMaintenanceResumeRecoveryV1", OperationID: health.OperationID,
				BootID: health.BootID, RequestSHA256: binding.request, HealthSHA256: backupHash(healthRaw), PITR: pitr, Route: route, Boundary: boundary}
			h, b, at := health, binding, now
			other := strings.Repeat("c", 64)
			switch fault {
			case "schema":
				r.Schema = "other"
			case "operation":
				r.OperationID += "-other"
			case "boot":
				r.BootID = "22222222-2222-2222-2222-222222222222"
			case "request":
				r.RequestSHA256 = other
			case "health hash":
				r.HealthSHA256 = other
			case "bucket":
				r.PITR.Bucket = "other-example-bucket"
			case "generation":
				r.PITR.Generation = "124"
			case "metageneration":
				r.PITR.Metageneration = "2"
			case "bytes":
				r.PITR.SHA256 = other
			case "settings":
				r.PITR.BucketSettingsSHA256 = other
			case "selected pairs":
				r.Route.SelectedPairsSHA256 = other
			case "verified pairs":
				r.Route.VerifiedPairsSHA256 = other
			case "object count":
				r.Route.Objects++
			case "download count":
				r.Route.DownloadedBytes++
			case "route history":
				r.Route.HistorySHA256 = other
			case "route byte binding":
				r.Route.ByteReceiptSHA256 = other
			case "approval":
				r.Boundary.ApprovalSHA256 = other
			case "recovery":
				r.Boundary.RecoverySHA256 = other
			case "PITR before health":
				r.PITR.ObservedAt = now.Add(-time.Nanosecond)
			case "route before bytes":
				r.Route.ObservedAt = now.Add(-time.Nanosecond)
			case "boundary before route":
				r.Boundary.ObservedAt = now.Add(-time.Nanosecond)
			case "route deadline":
				r.Route.ValidUntil = pitr.ValidUntil.Add(time.Second)
			case "review deadline":
				b.reviewUntil = now.Add(time.Second)
			case "expired":
				at = boundary.ValidUntil
			case "old health":
				h.RecordedAt = now.Add(-hostoperation.MaintenanceResumeEvidenceLifetime - time.Nanosecond)
				raw, _ := json.Marshal(h)
				r.HealthSHA256 = backupHash(raw)
			}
			// Even internally consistent hashes cannot substitute a different
			// generation, byte digest or settings for the pre-stop objects.
			if fault == "generation" || fault == "metageneration" || fault == "bytes" || fault == "settings" || fault == "bucket" {
				raw, _ := json.Marshal(r.PITR)
				r.Route.ByteReceiptSHA256 = backupHash(raw)
			}
			if got := validMaintenanceResumeRecovery(r, h, prior, priorRoute, b, at); got != (fault == "none") {
				t.Fatalf("unexpected recovery decision %v for %s", got, fault)
			}
		})
	}
}

func TestMaintenancePITRResumedRequiresNewEpochAndDocument(t *testing.T) {
	now := time.Now().UTC()
	before := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24),
		ConfigurationSHA256: strings.Repeat("a", 64), ManifestSHA256: strings.Repeat("b", 64), DocumentSHA256: strings.Repeat("c", 64),
		Epoch: hostmongo.Timestamp{Seconds: 1}, ClusterTime: hostmongo.Timestamp{Seconds: 2}, ObservedAt: now.Add(-time.Second)}}
	for _, fault := range []string{"none", "disabled", "config", "manifest", "id", "old document", "invalid document", "old epoch", "old clock", "old observation", "future"} {
		t.Run(fault, func(t *testing.T) {
			r := before
			r.Enabled = true
			r.Storage.DocumentSHA256 = strings.Repeat("d", 64)
			r.Storage.Epoch, r.Storage.ClusterTime = hostmongo.Timestamp{Seconds: 3}, hostmongo.Timestamp{Seconds: 3}
			r.Storage.ObservedAt = now
			switch fault {
			case "disabled":
				r.Enabled = false
			case "config":
				r.Storage.ConfigurationSHA256 = strings.Repeat("e", 64)
			case "manifest":
				r.Storage.ManifestSHA256 = strings.Repeat("e", 64)
			case "id":
				r.Storage.ConfigID = strings.Repeat("2", 24)
			case "old document":
				r.Storage.DocumentSHA256 = before.Storage.DocumentSHA256
			case "invalid document":
				r.Storage.DocumentSHA256 = strings.Repeat("0", 64)
			case "old epoch":
				r.Storage.Epoch = before.Storage.Epoch
			case "old clock":
				r.Storage.ClusterTime = before.Storage.ClusterTime
			case "old observation":
				r.Storage.ObservedAt = before.Storage.ObservedAt
			case "future":
				r.Storage.ObservedAt = now.Add(time.Nanosecond)
			}
			if validMaintenancePITRResumed(r, before, now.Add(-time.Millisecond), now) != (fault == "none") {
				t.Fatal("incorrect PITR receipt decision", fault)
			}
		})
	}
}

func TestMaintenanceRecoveryWithoutCustodyCannotEnablePITR(t *testing.T) {
	for _, s := range []*maintenanceResumeController{nil, {}} {
		if s.verifyRecovery(nil, nil, nil, nil, 100) == nil || s.resumePITR(time.Now().UTC()) == nil ||
			(s != nil && (!s.failed || s.pitr != nil || s.recovery != nil)) {
			t.Fatal("missing custody accepted")
		}
	}
}
