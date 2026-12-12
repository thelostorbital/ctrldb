// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type maintenanceCompletionFixture struct {
	now       time.Time
	prior     hostoperation.MaintenanceResumeHealth
	resumed   hostmongo.PBMPITRMaintenanceState
	recovered hostoperation.MaintenanceRecoveredHealth
	input     hostoperation.PITRVerificationInput
	pitr      hostoperation.PITRByteVerification
	route     vmmaintenance.RouteBytes
	binding   maintenanceResumeRecoveryBinding
	proof     hostoperation.MaintenanceResumeCompletionRecovery
	health    hostoperation.MaintenanceResumeCompletionHealth
	begun     hostoperation.MaintenanceResumeBegun
	engine    hostoperation.MaintenanceEngineResumed
	boot      hostoperation.BootStartResult
	seal      hostoperation.MaintenanceResumeCompleted
}

func newMaintenanceCompletionFixture() maintenanceCompletionFixture {
	now, hash := time.Now().UTC(), strings.Repeat("a", 64)
	drained := maintenanceDrainFixture(hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{
		ConfigID: strings.Repeat("1", 24), ConfigurationSHA256: hash, ManifestSHA256: hash,
		DocumentSHA256: strings.Repeat("b", 64), Epoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 20},
	}}, "rs0", now.Add(-10*time.Second))
	old := maintenanceBridgeFixture(drained, now.Add(-9*time.Second))
	prior := hostoperation.MaintenanceResumeHealth{OperationID: "restart-test", BootID: "11111111-1111-1111-1111-111111111111",
		RecoveryInput: old, Health: hostoperation.DatabaseHealthObservation{AuthorizationSHA256: hash, EffectiveTLSExpiresAt: now.Add(time.Hour)}}
	resumed := drained.Paused
	resumed.Enabled = true
	resumed.Storage.DocumentSHA256 = strings.Repeat("c", 64)
	resumed.Storage.Epoch, resumed.Storage.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 1}, hostmongo.Timestamp{Seconds: uint32(now.Unix()) - 1}
	resumed.Storage.ObservedAt = now.Add(-time.Second)
	window := old.Window
	window.ObservedAt, window.Backup.ObservedAt = now, now
	window.End, window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}, hostmongo.Timestamp{Seconds: uint32(now.Unix())}
	window.Chunks, window.Bytes = 2, 200
	bridge := old.Bridge
	bridge.ObservedAt, bridge.Backup.ObservedAt = now, now
	storage := resumed.Storage
	storage.ObservedAt, storage.ClusterTime = now, window.ClusterTime
	health := hostoperation.DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: hash,
		PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true,
		ObservedAt: now, EffectiveTLSExpiresAt: prior.Health.EffectiveTLSExpiresAt}
	recovered := hostoperation.MaintenanceRecoveredHealth{Schema: "HostMaintenanceRecoveredHealthV1", OperationID: prior.OperationID,
		BootID: prior.BootID, RequestSHA256: hash, PITROutcomeSHA256: hash, Health: health, Storage: storage,
		Window: window, Bridge: bridge, RecordedAt: now}
	input := hostoperation.PITRVerificationInput{Completed: old.Completed, Window: window, Bridge: bridge}
	binding := maintenanceResumeRecoveryBinding{hash, hash, hash, hash, "example-backup-bucket", "backup/", now.Add(time.Hour)}
	pitr := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: input.SHA256(),
		Bucket: binding.bucket, Object: binding.prefix + bridge.File, BucketDescriptorSHA256: hash, BucketSettingsSHA256: hash,
		Generation: "123", Metageneration: "1", Size: bridge.Size, DecodedSize: bridge.Size, CRC32C: "AAAAAA==", SHA256: hash,
		ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	pitrRaw, _ := json.Marshal(pitr)
	route := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: hash, InputSHA256: input.SHA256(),
		ByteReceiptSHA256: backupHash(pitrRaw), HomeRouteSHA256: hash, SelectedPairsSHA256: hash, VerifiedPairsSHA256: hash,
		Objects: window.Chunks + 3, DownloadedBytes: 1000, ObservedAt: now, CompletedAt: now, ValidUntil: pitr.ValidUntil}
	boundary := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: hash, ApprovalSHA256: hash,
		RecoverySHA256: hash, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash, ComputeSHA256: hash, CostComparisonSHA256: hash,
		ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
	recoveredRaw, _ := json.Marshal(recovered)
	proof := hostoperation.MaintenanceResumeCompletionRecovery{Schema: "HostMaintenanceResumeCompletionRecoveryV1", OperationID: prior.OperationID,
		BootID: prior.BootID, RequestSHA256: hash, HealthSHA256: backupHash(recoveredRaw), PITR: pitr, Route: route, Boundary: boundary}
	completionHealth := hostoperation.MaintenanceResumeCompletionHealth{Schema: "HostMaintenanceResumeCompletionHealthV1",
		Recovery: proof, Health: recovered, RecordedAt: now}
	begun := hostoperation.MaintenanceResumeBegun{OperationID: prior.OperationID, BootID: prior.BootID,
		AuthorizationSHA256: hash, StopSealSHA256: hash, IntentSHA256: hash}
	// These represent receipts retained after the separate engine validator.
	engine := hostoperation.MaintenanceEngineResumed{BootID: prior.BootID, AuthorizationSHA256: hash, EngineSHA256: hash,
		Loaded:  []hostsystemd.LoadReceipt{{Unit: "containerd"}, {Unit: "docker"}},
		Started: []hostsystemd.StartReceipt{{Unit: "containerd"}, {Unit: "docker"}}}
	boot := hostoperation.BootStartResult{Schema: "HostBootStartResultV1", BootID: prior.BootID, AuthorizationSHA256: hash,
		EngineSHA256: hash, Loaded: engine.Loaded, Started: engine.Started, Health: health, CompletedAt: now}
	records := map[string]string{}
	for index, step := range []string{"intent", "engine-completed", "mongo-intent", "mongo-acknowledged", "mongo-started",
		"pbm-intent", "pbm-acknowledged", "pbm-started", "health", "pitr-intent", "pitr-completed", "recovered-health", "completion-health"} {
		records[fmt.Sprintf("%02d-%s.json", index, step)] = hash
	}
	seal := hostoperation.MaintenanceResumeCompleted{Schema: "HostMaintenanceResumeCompletedV1", OperationID: prior.OperationID, BootID: prior.BootID,
		RequestSHA256: hash, StopSealSHA256: hash, BootJournalSHA256: hash, Boot: boot, Records: records, RecordedAt: now}
	return maintenanceCompletionFixture{now, prior, resumed, recovered, input, pitr, route, binding, proof, completionHealth, begun, engine, boot, seal}
}

func TestMaintenanceCompletionRecoveryAllowsGrowthButPinsBridge(t *testing.T) {
	for _, fault := range []string{"none", "operation", "health", "generation", "route shrink", "byte shrink", "approval", "expired", "window substitution"} {
		t.Run(fault, func(t *testing.T) {
			f := newMaintenanceCompletionFixture()
			priorRoute := f.route
			priorRoute.Objects--
			priorRoute.DownloadedBytes -= 100
			priorRoute.SelectedPairsSHA256, priorRoute.VerifiedPairsSHA256 = strings.Repeat("b", 64), strings.Repeat("b", 64)
			r, at := f.proof, f.now
			switch fault {
			case "operation":
				r.OperationID += "-other"
			case "health":
				r.HealthSHA256 = strings.Repeat("b", 64)
			case "generation":
				r.PITR.Generation = "124"
				raw, _ := json.Marshal(r.PITR)
				r.Route.ByteReceiptSHA256 = backupHash(raw)
			case "route shrink":
				priorRoute.Objects = r.Route.Objects + 1
			case "byte shrink":
				priorRoute.DownloadedBytes = r.Route.DownloadedBytes + 1
			case "approval":
				r.Boundary.ApprovalSHA256 = strings.Repeat("b", 64)
			case "expired":
				at = r.Boundary.ValidUntil
			case "window substitution":
				f.input.Window.IndexSHA256 = strings.Repeat("b", 64)
			}
			if validMaintenanceCompletionRecovery(r, f.recovered, f.input, f.pitr, priorRoute, f.binding, at) != (fault == "none") {
				t.Fatal("incorrect completion proof", fault)
			}
		})
	}
}

func TestMaintenanceCompletionHealthBindsFreshProofAndCoverage(t *testing.T) {
	for _, fault := range []string{"none", "schema", "proof", "outcome", "old coverage", "old clock", "old chunks", "old bytes", "before provider", "stale", "future"} {
		t.Run(fault, func(t *testing.T) {
			f := newMaintenanceCompletionFixture()
			r, at := f.health, f.now
			switch fault {
			case "schema":
				r.Schema = "other"
			case "proof":
				r.Recovery.HealthSHA256 = strings.Repeat("b", 64)
			case "outcome":
				r.Health.PITROutcomeSHA256 = strings.Repeat("b", 64)
			case "old coverage":
				r.Health.Window.End.Seconds--
			case "old clock":
				r.Health.Window.ClusterTime.Seconds--
			case "old chunks":
				r.Health.Window.Chunks--
			case "old bytes":
				r.Health.Window.Bytes--
			case "before provider":
				r.Health.Health.ObservedAt = f.now.Add(-time.Nanosecond)
			case "stale":
				at = f.now.Add(31 * time.Second)
			case "future":
				r.RecordedAt = f.now.Add(time.Nanosecond)
			}
			if validMaintenanceCompletionHealth(r, f.proof, f.prior, f.recovered, f.resumed, f.binding.request, f.now.Add(-time.Millisecond), at) != (fault == "none") {
				t.Fatal("incorrect completion health", fault)
			}
		})
	}
}

func TestMaintenanceCompletedBootAndSealBindRetainedReceipts(t *testing.T) {
	for _, fault := range []string{"none", "schema", "boot", "authorization", "engine", "loads", "starts", "health", "old completion", "future"} {
		t.Run("boot "+fault, func(t *testing.T) {
			f := newMaintenanceCompletionFixture()
			r := f.boot
			switch fault {
			case "schema":
				r.Schema = "other"
			case "boot":
				r.BootID = "22222222-2222-2222-2222-222222222222"
			case "authorization":
				r.AuthorizationSHA256 = strings.Repeat("b", 64)
			case "engine":
				r.EngineSHA256 = strings.Repeat("b", 64)
			case "loads":
				r.Loaded = r.Loaded[:1]
			case "starts":
				r.Started = r.Started[:1]
			case "health":
				r.Health.PrimaryAvailable = false
			case "old completion":
				r.CompletedAt = f.now.Add(-time.Second)
			case "future":
				r.CompletedAt = f.now.Add(time.Nanosecond)
			}
			if validMaintenanceCompletedBoot(r, f.engine, f.health, f.now.Add(-time.Millisecond), f.now) != (fault == "none") {
				t.Fatal("incorrect completed boot", fault)
			}
		})
	}
	for _, fault := range []string{"none", "refresh", "schema", "operation", "boot", "request", "stop seal", "boot journal", "boot result",
		"missing stage", "extra stage", "bad stage", "intent", "PITR outcome", "refresh missing", "refresh extra", "refresh hash", "future"} {
		t.Run("seal "+fault, func(t *testing.T) {
			f := newMaintenanceCompletionFixture()
			r, refreshes := f.seal, []string(nil)
			switch fault {
			case "refresh":
				refreshes = []string{strings.Repeat("b", 64)}
				r.Records["request-refresh.001.json"] = refreshes[0]
			case "schema":
				r.Schema = "other"
			case "operation":
				r.OperationID += "-other"
			case "boot":
				r.BootID = "22222222-2222-2222-2222-222222222222"
			case "request":
				r.RequestSHA256 = strings.Repeat("b", 64)
			case "stop seal":
				r.StopSealSHA256 = strings.Repeat("b", 64)
			case "boot journal":
				r.BootJournalSHA256 = ""
			case "boot result":
				r.Boot.Health.PrimaryAvailable = false
			case "missing stage":
				delete(r.Records, "08-health.json")
			case "extra stage":
				r.Records["unknown.json"] = strings.Repeat("a", 64)
			case "bad stage":
				r.Records["08-health.json"] = strings.Repeat("0", 64)
			case "intent":
				r.Records["00-intent.json"] = strings.Repeat("b", 64)
			case "PITR outcome":
				r.Records["10-pitr-completed.json"] = strings.Repeat("b", 64)
			case "refresh missing":
				refreshes = []string{strings.Repeat("b", 64)}
			case "refresh extra":
				r.Records["request-refresh.001.json"] = strings.Repeat("b", 64)
			case "refresh hash":
				refreshes = []string{strings.Repeat("b", 64)}
				r.Records["request-refresh.001.json"] = strings.Repeat("c", 64)
			case "future":
				r.RecordedAt = f.now.Add(time.Nanosecond)
			}
			if validMaintenanceResumeCompleted(r, f.begun, f.boot, f.recovered, refreshes, f.binding.request, f.now.Add(-time.Millisecond), f.now) != (fault == "none" || fault == "refresh") {
				t.Fatal("incorrect completion seal", fault)
			}
		})
	}
}

func TestMaintenanceCompletionRequiresLiveCustody(t *testing.T) {
	for _, s := range []*maintenanceResumeController{nil, {}} {
		now := time.Now().UTC()
		if s.verifyCompletionRecovery(nil, nil, nil, nil, 100) == nil || s.observeCompletionHealth(now) == nil ||
			s.completeBoot(now) == nil || s.complete(now) == nil || s.finish(now) == nil || s.refresh(nil, now) == nil ||
			(s != nil && (!s.failed || s.controllerCompleted || s.terminalValidated)) {
			t.Fatal("completion accepted without custody")
		}
	}
}
