// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func completionRecoveryFixture(t *testing.T) (*maintenanceResumeSession, maintenanceResumeCompletionRecovery, time.Time) {
	t.Helper()
	s, at := recoveredBootFixture(t)
	input, ok := s.recoveredVerificationInput(at)
	if !ok {
		t.Fatal("recovered input")
	}
	var oldBytes maintenanceBytesRecord
	var oldRoute maintenanceRouteBytesRecord
	var oldBoundary maintenanceProviderBoundaryRecord
	old := s.history.stopped
	if !decodeAutomationRecord(old.bytesFile.data, &oldBytes) ||
		!decodeAutomationRecord(old.routeBytesFile.data, &oldRoute) ||
		!decodeAutomationRecord(old.providerBoundaryFile.data, &oldBoundary) {
		t.Fatal("prior recovery")
	}
	pitr := oldBytes.Receipt
	pitr.InputSHA256 = input.SHA256()
	pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil = at.Add(time.Second), at.Add(2*time.Second), at.Add(50*time.Second)
	raw, _ := json.Marshal(pitr)
	route := oldRoute.Route
	route.InputSHA256, route.ByteReceiptSHA256 = input.SHA256(), maintenanceDigest(raw)
	route.Objects++
	route.DownloadedBytes += 20
	route.SelectedPairsSHA256, route.VerifiedPairsSHA256 = strings.Repeat("1", 64), strings.Repeat("2", 64)
	route.ObservedAt, route.CompletedAt, route.ValidUntil = pitr.VerifiedAt, at.Add(3*time.Second), pitr.ValidUntil
	boundary := oldBoundary.Boundary
	boundary.ObservedAt, boundary.CompletedAt, boundary.ValidUntil = route.CompletedAt, at.Add(4*time.Second), pitr.ValidUntil
	raw, _ = json.Marshal(s.recovered)
	proof := maintenanceResumeCompletionRecovery{"HostMaintenanceResumeCompletionRecoveryV1", s.request.review.OperationID,
		s.bootID, s.request.SHA256(), maintenanceDigest(raw), pitr, route, boundary}
	return s, proof, at.Add(5 * time.Second)
}

func TestMaintenanceResumeCompletionRecoveryBindsNewWindowAndOriginalBridge(t *testing.T) {
	s, good, now := completionRecoveryFixture(t)
	if !s.validCompletionRecovery(good, now) {
		t.Fatal("new recovery route refused")
	}
	for name, mutate := range map[string]func(*maintenanceResumeCompletionRecovery){
		"schema":    func(r *maintenanceResumeCompletionRecovery) { r.Schema = "unknown" },
		"boot":      func(r *maintenanceResumeCompletionRecovery) { r.BootID = priorBootID },
		"operation": func(r *maintenanceResumeCompletionRecovery) { r.OperationID = "foreign" },
		"request":   func(r *maintenanceResumeCompletionRecovery) { r.RequestSHA256 = "foreign" },
		"health":    func(r *maintenanceResumeCompletionRecovery) { r.HealthSHA256 = "foreign" },
		"old window": func(r *maintenanceResumeCompletionRecovery) {
			r.PITR.InputSHA256 = s.health.RecoveryInput.SHA256()
			r.Route.InputSHA256 = r.PITR.InputSHA256
		},
		"bucket":         func(r *maintenanceResumeCompletionRecovery) { r.PITR.Bucket = "foreign" },
		"object":         func(r *maintenanceResumeCompletionRecovery) { r.PITR.Object = "foreign" },
		"generation":     func(r *maintenanceResumeCompletionRecovery) { r.PITR.Generation = "124" },
		"metageneration": func(r *maintenanceResumeCompletionRecovery) { r.PITR.Metageneration = "2" },
		"checksum":       func(r *maintenanceResumeCompletionRecovery) { r.PITR.CRC32C = "AQAAAA==" },
		"content":        func(r *maintenanceResumeCompletionRecovery) { r.PITR.SHA256 = strings.Repeat("3", 64) },
		"early read": func(r *maintenanceResumeCompletionRecovery) {
			r.PITR.ObservedAt = s.recovered.RecordedAt.Add(-time.Second)
		},
		"expired bytes":     func(r *maintenanceResumeCompletionRecovery) { r.PITR.ValidUntil = now },
		"missing chunks":    func(r *maintenanceResumeCompletionRecovery) { r.Route.Objects = s.recovered.Window.Chunks + 2 },
		"missing bytes":     func(r *maintenanceResumeCompletionRecovery) { r.Route.DownloadedBytes = 1 },
		"early route":       func(r *maintenanceResumeCompletionRecovery) { r.Route.ObservedAt = s.recovered.RecordedAt },
		"route deadline":    func(r *maintenanceResumeCompletionRecovery) { r.Route.ValidUntil = r.PITR.ValidUntil.Add(time.Second) },
		"empty pairs":       func(r *maintenanceResumeCompletionRecovery) { r.Route.SelectedPairsSHA256 = "" },
		"empty byte hashes": func(r *maintenanceResumeCompletionRecovery) { r.Route.VerifiedPairsSHA256 = "" },
		"foreign recovery":  func(r *maintenanceResumeCompletionRecovery) { r.Boundary.RecoverySHA256 = "foreign" },
		"foreign approval":  func(r *maintenanceResumeCompletionRecovery) { r.Boundary.ApprovalSHA256 = "foreign" },
		"early boundary":    func(r *maintenanceResumeCompletionRecovery) { r.Boundary.ObservedAt = s.recovered.RecordedAt },
		"expired boundary":  func(r *maintenanceResumeCompletionRecovery) { r.Boundary.ValidUntil = now },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutate(&bad)
			raw, _ := json.Marshal(bad.PITR)
			bad.Route.ByteReceiptSHA256 = maintenanceDigest(raw)
			if s.validCompletionRecovery(bad, now) {
				t.Fatal("changed completion proof accepted")
			}
		})
	}
	if s.validCompletionRecovery(good, good.PITR.ValidUntil) || noMaintenanceFence(s.root) ||
		len(s.journal.records) != 12 || s.bootCompleted != nil {
		t.Fatal("proof validity extended or proof alone completed maintenance")
	}
}

func TestMaintenanceResumeCompletionRecoveryDoesNotRefreshHealth(t *testing.T) {
	s, proof, _ := completionRecoveryFixture(t)
	now := s.recovered.RecordedAt.Add(40 * time.Second)
	before, _ := json.Marshal(s.recovered)
	if !s.validCompletionRecovery(proof, now) || s.currentRecoveredHealth(now) {
		t.Fatal("historical provider proof refused or stale health rejuvenated")
	}
	next := nextResumeRefresh(t, s.request, now.Add(time.Second))
	if s.journal.recordRefresh(context.Background(), s.request, next, now.Add(time.Second)) != nil {
		t.Fatal("request refresh")
	}
	s.request = next
	proof.RequestSHA256 = next.SHA256()
	if !s.validCompletionRecovery(proof, now.Add(2*time.Second)) || s.currentRecoveredHealth(now.Add(2*time.Second)) {
		t.Fatal("request refresh lost old proof binding or extended health freshness")
	}
	after, _ := json.Marshal(s.recovered)
	if string(before) != string(after) || noMaintenanceFence(s.root) {
		t.Fatal("historical evidence changed or fence released")
	}
}

func TestMaintenanceResumeStageRequestUsesJournalOrder(t *testing.T) {
	j, original, at := resumeRefreshFixture(t)
	next := nextResumeRefresh(t, original, at.Add(time.Second))
	sharedTime := at.Add(2 * time.Second)
	if j.recordRefresh(context.Background(), original, next, sharedTime) != nil ||
		j.append(context.Background(), "engine-completed", struct{}{}, sharedTime) != nil {
		t.Fatal("refresh before stage")
	}
	last := nextResumeRefresh(t, next, sharedTime)
	if j.recordRefresh(context.Background(), next, last, sharedTime) != nil {
		t.Fatal("refresh after stage")
	}
	for index, want := range []ParsedMaintenanceRequest{original, next} {
		got, err := j.requestAtStage(index)
		if err != nil || got.SHA256() != want.SHA256() {
			t.Fatal("timestamp equality selected wrong authorization", index, err)
		}
	}
	for _, index := range []int{-1, 2, 100} {
		if _, err := j.requestAtStage(index); err == nil {
			t.Fatal("unknown stage admitted")
		}
	}
}

func TestMaintenanceResumeCompletionRejectsRehashedRecoveryMetadata(t *testing.T) {
	s, good, now := completionRecoveryFixture(t)
	original := *s.recovered
	for name, mutate := range map[string]func(*maintenanceRecoveredHealth){
		"missing bridge": func(r *maintenanceRecoveredHealth) { r.Bridge.Found = false },
		"other bridge":   func(r *maintenanceRecoveredHealth) { r.Bridge.File += ".other" },
		"changed bytes":  func(r *maintenanceRecoveredHealth) { r.Bridge.Size++ },
		"old bridge": func(r *maintenanceRecoveredHealth) {
			r.Bridge.ObservedAt = r.Window.ObservedAt.Add(-time.Second)
		},
		"future bridge": func(r *maintenanceRecoveredHealth) {
			r.Bridge.ObservedAt = r.RecordedAt.Add(time.Second)
		},
		"before epoch": func(r *maintenanceRecoveredHealth) { r.Window.End.Seconds-- },
		"unhealthy":    func(r *maintenanceRecoveredHealth) { r.Health.PrimaryAvailable = false },
	} {
		t.Run(name, func(t *testing.T) {
			*s.recovered = original
			mutate(s.recovered)
			payload, _ := json.Marshal(s.recovered)
			var record maintenanceResumeRecord
			if !decodeAutomationRecord(s.journal.records[11].data, &record) {
				t.Fatal("wrapper")
			}
			record.Payload = payload
			raw, _ := json.Marshal(record)
			if s.journal.child.WriteFile(resumeStepName(11), raw, 0600) != nil {
				t.Fatal("rewrite")
			}
			s.journal.records[11].data = raw
			proof := good
			proof.HealthSHA256 = maintenanceDigest(payload)
			input := PITRVerificationInput{s.health.RecoveryInput.Completed, s.recovered.Bridge, s.recovered.Window}
			proof.PITR.InputSHA256, proof.Route.InputSHA256 = input.SHA256(), input.SHA256()
			pitr, _ := json.Marshal(proof.PITR)
			proof.Route.ByteReceiptSHA256 = maintenanceDigest(pitr)
			if s.journal.revalidate() != nil {
				t.Fatal("fixture failed structural validation")
			}
			if s.validCompletionRecovery(proof, now) || s.currentRecoveredHealth(now) || noMaintenanceFence(s.root) {
				t.Fatal("self-consistent hashes hid invalid recovery semantics")
			}
		})
	}
}
