// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func resumeRecoveryFixture(t *testing.T) (*maintenanceResumeSession, maintenanceResumeRecovery, time.Time) {
	t.Helper()
	old, root, _, seal, request, at := resumeHistoryFixture(t, "restart")
	var bridge maintenanceBridgeRecord
	var originalBytes maintenanceBytesRecord
	var originalRoute maintenanceRouteBytesRecord
	var originalBoundary maintenanceProviderBoundaryRecord
	var drain maintenanceDrainRecord
	if !decodeAutomationRecord(old.bridgeFile.data, &bridge) || !decodeAutomationRecord(old.bytesFile.data, &originalBytes) ||
		!decodeAutomationRecord(old.routeBytesFile.data, &originalRoute) || !decodeAutomationRecord(old.providerBoundaryFile.data, &originalBoundary) ||
		!decodeAutomationRecord(old.drainFile.data, &drain) {
		t.Fatal("fixture records")
	}
	j, err := createMaintenanceResumeJournal(root, request.review.OperationID, nextBootID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	for _, step := range maintenanceResumeSteps[:8] {
		var payload any = struct{}{}
		if step == "intent" {
			raw, _ := json.Marshal(request.request)
			payload = maintenanceResumeIntent{"HostMaintenanceResumeIntentV1", maintenanceDigest(old.stopSealFile.data),
				old.intent.AuthorizationSHA256, old.engineFiles.SHA256(), request.SHA256(), raw}
		}
		if j.append(context.Background(), step, payload, at) != nil {
			t.Fatal("journal prefix")
		}
	}
	input := bridge.Input
	input.Window.ObservedAt, input.Window.Backup.ObservedAt = at, at
	input.Bridge.ObservedAt, input.Bridge.Backup.ObservedAt = at, at
	h := &maintenanceResumeHealth{Schema: "HostMaintenanceResumeHealthV1", OperationID: request.review.OperationID,
		BootID: nextBootID, RequestSHA256: request.SHA256(), StopSealSHA256: maintenanceDigest(old.stopSealFile.data),
		Health: DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: old.intent.AuthorizationSHA256,
			PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true, ObservedAt: at},
		Paused: drain.Observation, RecoveryInput: input, RecordedAt: at}
	if j.append(context.Background(), "health", h, at) != nil {
		t.Fatal("health record")
	}
	s := &maintenanceResumeSession{root: root, request: request, bootID: nextBootID,
		history: &maintenanceResumeHistory{old, seal, nextBootID}, health: h, journal: j,
		expected: maintenanceResumeInputs{backupBucket: old.backupBucket, backupPrefix: old.backupPrefix}}
	raw, _ := json.Marshal(h)
	pitr := originalBytes.Receipt
	pitr.InputSHA256 = input.SHA256()
	pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil = at.Add(time.Second), at.Add(2*time.Second), at.Add(40*time.Second)
	pitrRaw, _ := json.Marshal(pitr)
	route := originalRoute.Route
	route.InputSHA256, route.ByteReceiptSHA256 = input.SHA256(), maintenanceDigest(pitrRaw)
	route.ObservedAt, route.CompletedAt, route.ValidUntil = at.Add(2*time.Second), at.Add(3*time.Second), pitr.ValidUntil
	boundary := originalBoundary.Boundary
	boundary.ObservedAt, boundary.CompletedAt, boundary.ValidUntil = at.Add(3*time.Second), at.Add(4*time.Second), at.Add(30*time.Second)
	r := maintenanceResumeRecovery{"HostMaintenanceResumeRecoveryV1", request.review.OperationID, nextBootID, request.SHA256(), maintenanceDigest(raw), pitr, route, boundary}
	return s, r, at.Add(5 * time.Second)
}

func TestMaintenanceResumeRecoveryRequiresFreshSameGenerationProofs(t *testing.T) {
	s, good, now := resumeRecoveryFixture(t)
	if !s.validResumeRecovery(good, now) {
		t.Fatal("valid proof lineage refused")
	}
	for _, mutate := range []func(*maintenanceResumeRecovery){
		func(r *maintenanceResumeRecovery) { r.Schema = "unknown" },
		func(r *maintenanceResumeRecovery) { r.BootID = priorBootID },
		func(r *maintenanceResumeRecovery) { r.OperationID = "foreign" },
		func(r *maintenanceResumeRecovery) { r.RequestSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.HealthSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.PITR.InputSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.PITR.Bucket = "foreign" },
		func(r *maintenanceResumeRecovery) { r.PITR.Object = "foreign" },
		func(r *maintenanceResumeRecovery) { r.PITR.Generation = "124" },
		func(r *maintenanceResumeRecovery) { r.PITR.Metageneration = "2" },
		func(r *maintenanceResumeRecovery) { r.PITR.CRC32C = "AQAAAA==" },
		func(r *maintenanceResumeRecovery) { r.PITR.SHA256 = r.PITR.BucketSettingsSHA256 },
		func(r *maintenanceResumeRecovery) { r.PITR.ObservedAt = s.health.RecordedAt.Add(-time.Second) },
		func(r *maintenanceResumeRecovery) { r.PITR.ValidUntil = now },
		func(r *maintenanceResumeRecovery) { r.Route.SelectedPairsSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.Route.VerifiedPairsSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.Route.Objects++ },
		func(r *maintenanceResumeRecovery) { r.Route.DownloadedBytes++ },
		func(r *maintenanceResumeRecovery) { r.Route.ObservedAt = s.health.RecordedAt },
		func(r *maintenanceResumeRecovery) { r.Boundary.RecoverySHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.Boundary.ApprovalSHA256 = "foreign" },
		func(r *maintenanceResumeRecovery) { r.Boundary.ObservedAt = s.health.RecordedAt },
		func(r *maintenanceResumeRecovery) { r.Boundary.ValidUntil = now },
	} {
		bad := good
		mutate(&bad)
		// Keep the receipt hash consistent to test semantic/generation binding,
		// rather than relying only on a stale hash to reject substitutions.
		raw, _ := json.Marshal(bad.PITR)
		bad.Route.ByteReceiptSHA256 = maintenanceDigest(raw)
		if s.validResumeRecovery(bad, now) {
			t.Fatal("changed proof accepted")
		}
	}
	if s.validResumeRecovery(good, good.Boundary.ValidUntil) {
		t.Fatal("expired proof accepted")
	}
	s.health.Health.PrimaryAvailable = false
	raw, _ := json.Marshal(s.health)
	good.HealthSHA256 = maintenanceDigest(raw)
	if s.validResumeRecovery(good, now) {
		t.Fatal("altered unhealthy receipt accepted")
	}
}

func TestMaintenanceResumePITRCannotMutateFromProofsAlone(t *testing.T) {
	s, proof, _ := resumeRecoveryFixture(t)
	if result, err := s.resumePITR(context.Background(), proof); err == nil || result != (hostmongo.PBMPITRMaintenanceState{}) || !s.failed {
		t.Fatal("proof alone resumed PITR")
	}
	a := &maintenanceResumePITRAuthority{session: s, recovery: proof}
	intent := hostmongo.PBMPITRMaintenanceIntent{Enabled: true}
	if a.BeforePBMPITRMaintenance(context.Background(), intent) == nil ||
		a.RevalidatePBMPITRMaintenance(context.Background(), intent) == nil ||
		a.RecordPBMPITRMaintenance(context.Background(), intent, hostmongo.PBMPITRMaintenanceState{Enabled: true}) == nil ||
		len(s.journal.records) != 9 || noMaintenanceFence(s.root) {
		t.Fatal("unadmitted callback advanced recovery")
	}
}

func TestMaintenanceResumePITROutcomeBindsConditionalUpdate(t *testing.T) {
	_, _, _, pause, _ := pauseJournalFixture(t)
	intent := pause.Intent
	intent.Previous.Enabled, intent.Enabled = false, true
	result := hostmongo.PBMPITRMaintenanceState{Storage: intent.Previous.Storage, Enabled: true}
	result.Storage.DocumentSHA256, result.Storage.Epoch = intent.DocumentSHA256, intent.Epoch
	result.Storage.ObservedAt = time.Now().UTC()
	if !validResumedPITR(intent, result) {
		t.Fatal("valid result refused")
	}
	staleIntent, staleResult := intent, result
	staleIntent.Epoch = intent.Previous.Storage.Epoch
	staleResult.Storage.Epoch = staleIntent.Epoch
	if validResumedPITR(staleIntent, staleResult) {
		t.Fatal("unchanged epoch accepted")
	}
	staleIntent, staleResult = intent, result
	staleIntent.DocumentSHA256 = intent.Previous.Storage.DocumentSHA256
	staleResult.Storage.DocumentSHA256 = staleIntent.DocumentSHA256
	if validResumedPITR(staleIntent, staleResult) {
		t.Fatal("unchanged paused document accepted")
	}
	for _, mutate := range []func(*hostmongo.PBMPITRMaintenanceState){
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Enabled = false },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.ConfigID = "foreign" },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.ConfigurationSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.DocumentSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.ManifestSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.Epoch.Increment++ },
		func(r *hostmongo.PBMPITRMaintenanceState) { r.Storage.ClusterTime.Seconds-- },
		func(r *hostmongo.PBMPITRMaintenanceState) {
			r.Storage.ObservedAt = intent.Previous.Storage.ObservedAt.Add(-time.Second)
		},
	} {
		bad := result
		mutate(&bad)
		if validResumedPITR(intent, bad) {
			t.Fatal("foreign conditional result accepted")
		}
	}
}
