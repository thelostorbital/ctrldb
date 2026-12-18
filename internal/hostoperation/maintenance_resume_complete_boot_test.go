// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func recoveredBootFixture(t *testing.T) (*maintenanceResumeSession, time.Time) {
	t.Helper()
	s, recovery, now := resumeRecoveryFixture(t)
	previous := s.health.Paused.Paused
	previous.Storage.ObservedAt = now.Add(-4 * time.Second)
	previous.Storage.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix() - 5)}
	intent := hostmongo.PBMPITRMaintenanceIntent{Previous: previous, Enabled: true,
		Epoch: previous.Storage.ClusterTime, DocumentSHA256: strings.Repeat("e", 64)}
	if s.journal.append(context.Background(), "pitr-intent",
		maintenanceResumePITRIntent{"HostMaintenancePITRResumeIntentV1", recovery, intent}, now.Add(-3*time.Second)) != nil {
		t.Fatal("intent")
	}
	state := hostmongo.PBMPITRMaintenanceState{Storage: previous.Storage, Enabled: true}
	state.Storage.DocumentSHA256, state.Storage.Epoch = intent.DocumentSHA256, intent.Epoch
	state.Storage.ObservedAt = now.Add(-2 * time.Second)
	state.Storage.ClusterTime.Seconds = uint32(now.Unix())
	if s.journal.append(context.Background(), "pitr-completed",
		maintenanceResumePITROutcome{"HostMaintenancePITRResumedV1", maintenanceDigest(s.journal.records[9].data), state}, now.Add(-2*time.Second)) != nil {
		t.Fatal("outcome")
	}
	window := s.health.RecoveryInput.Window
	window.ObservedAt, window.Backup.ObservedAt = now.Add(-time.Second), now.Add(-time.Second)
	window.ClusterTime, window.End = state.Storage.ClusterTime, state.Storage.Epoch
	window.Chunks++
	window.Bytes += 10
	storage := state.Storage
	storage.ObservedAt = now.Add(-time.Millisecond)
	health := s.health.Health
	health.ObservedAt, health.EffectiveTLSExpiresAt = now.Add(-2*time.Second), now.Add(time.Hour)
	bridge := s.health.RecoveryInput.Bridge
	bridge.ObservedAt, bridge.Backup.ObservedAt = now.Add(-time.Second), now.Add(-time.Second)
	r := &maintenanceRecoveredHealth{"HostMaintenanceRecoveredHealthV1", s.request.review.OperationID, s.bootID,
		s.request.SHA256(), maintenanceDigest(s.journal.records[10].data), health, storage, window, bridge, now}
	if s.journal.append(context.Background(), "recovered-health", r, now) != nil {
		t.Fatal("recovered")
	}
	s.recovered = r
	s.pitrAuthority = &maintenanceResumePITRAuthority{session: s, intent: &intent}
	return s, now
}

func TestMaintenanceRecoveredBootStageRequiresPinnedFreshHealth(t *testing.T) {
	s, now := recoveredBootFixture(t)
	if !s.currentRecoveredHealth(now) {
		t.Fatal("valid recovered health refused")
	}
	s.bootJournal = &bootJournal{next: 11}
	if !s.serviceResumeBootStage(now) {
		t.Fatal("normal service observation stage refused")
	}
	for _, next := range []int{12, 13} {
		s.bootJournal.next = next
		s.bootCompletionAttempted = false
		if s.serviceResumeBootStage(now) {
			t.Fatal("late stage admitted without completion attempt")
		}
		s.bootCompletionAttempted = true
		if s.serviceResumeBootStage(now) {
			t.Fatal("completion admitted before provider verification and fresh health")
		}
		if s.serviceResumeBootStage(now.Add(31 * time.Second)) {
			t.Fatal("stale recovered health extended boot")
		}
	}
	s.bootJournal.next = 14
	if s.serviceResumeBootStage(now) {
		t.Fatal("unknown boot stage admitted")
	}
	original := *s.recovered
	for _, mutate := range []func(*maintenanceRecoveredHealth){
		func(r *maintenanceRecoveredHealth) { r.BootID = priorBootID },
		func(r *maintenanceRecoveredHealth) { r.RequestSHA256 = "foreign" },
		func(r *maintenanceRecoveredHealth) { r.PITROutcomeSHA256 = "foreign" },
		func(r *maintenanceRecoveredHealth) { r.Health.PrimaryAvailable = false },
		func(r *maintenanceRecoveredHealth) { r.Health.PBMStorageConfigured = false },
		func(r *maintenanceRecoveredHealth) { r.Health.EffectiveTLSExpiresAt = now },
		func(r *maintenanceRecoveredHealth) { r.Storage.Epoch.Increment++ },
		func(r *maintenanceRecoveredHealth) { r.Window.End.Seconds-- },
	} {
		*s.recovered = original
		mutate(s.recovered)
		if s.currentRecoveredHealth(now) {
			t.Fatal("changed recovery observation admitted")
		}
	}
	*s.recovered = original
	if noMaintenanceFence(s.root) {
		t.Fatal("health observation cleared fence")
	}
}

func TestMaintenanceRecoveredBootCannotCompleteWithoutNativeCustody(t *testing.T) {
	s, _ := recoveredBootFixture(t)
	if result, err := s.completeRecoveredBoot(context.Background()); err == nil || result.Schema != "" || !s.failed ||
		s.bootCompleted != nil || len(s.journal.records) != 12 || noMaintenanceFence(s.root) {
		t.Fatal("recorded health alone completed boot or cleared fence")
	}
}
