// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

func (s *maintenanceResumeSession) currentRecoveredHealth(now time.Time) bool {
	return s != nil && s.request.fresh(now) && s.recoveredHealthAt(now)
}

// This validates the recorded observation at a supplied time. Historical
// validation is useful for provider byte proofs, but cannot authorize boot
// completion or stand in for a new live health probe.
func (s *maintenanceResumeSession) recoveredHealthAt(now time.Time) bool {
	if s == nil || s.recovered == nil || s.health == nil || s.history == nil || s.history.stopped == nil ||
		s.journal == nil || len(s.journal.records) < 12 || s.journal.revalidate() != nil ||
		s.pitrAuthority == nil || s.pitrAuthority.intent == nil {
		return false
	}
	r := s.recovered
	request, requestErr := s.journal.requestAtStage(11)
	raw, err := json.Marshal(r)
	var record maintenanceResumeRecord
	if err != nil || requestErr != nil || r.RequestSHA256 != request.SHA256() ||
		!decodeAutomationRecord(s.journal.records[11].data, &record) || !bytes.Equal(record.Payload, raw) ||
		record.RecordedAt != r.RecordedAt {
		return false
	}
	return s.validRecoveredObservation(*r, now)
}

func (s *maintenanceResumeSession) validRecoveredObservation(r maintenanceRecoveredHealth, now time.Time) bool {
	if s == nil || s.health == nil || s.history == nil || s.history.stopped == nil ||
		s.journal == nil || len(s.journal.records) < 11 ||
		s.pitrAuthority == nil || s.pitrAuthority.intent == nil {
		return false
	}
	h := r.Health
	var outcomeRecord maintenanceResumeRecord
	var outcome maintenanceResumePITROutcome
	if r.Schema != "HostMaintenanceRecoveredHealthV1" ||
		r.OperationID != s.request.review.OperationID || r.BootID != s.bootID ||
		r.PITROutcomeSHA256 != maintenanceDigest(s.journal.records[10].data) ||
		!decodeAutomationRecord(s.journal.records[10].data, &outcomeRecord) || !decodeAutomationRecord(outcomeRecord.Payload, &outcome) ||
		outcome.Schema != "HostMaintenancePITRResumedV1" || outcome.IntentSHA256 != maintenanceDigest(s.journal.records[9].data) ||
		!validResumedPITR(*s.pitrAuthority.intent, outcome.State) ||
		h.Schema != "HostDatabaseHealthV1" || h.AuthorizationSHA256 != s.history.stopped.intent.AuthorizationSHA256 ||
		h.ObservedAt.Before(outcome.State.Storage.ObservedAt) ||
		!h.PrimaryAvailable || !h.PBMAgentAvailable || !h.PBMStorageReachable || !h.PBMStorageConfigured ||
		!databaseHealthFresh(h.ObservedAt, now) || !databaseHealthFresh(r.RecordedAt, now) ||
		r.RecordedAt.Before(h.ObservedAt) || h.EffectiveTLSExpiresAt.Location() != time.UTC || !now.Before(h.EffectiveTLSExpiresAt) ||
		r.Window.ObservedAt.Before(h.ObservedAt) || r.Bridge.ObservedAt.Before(r.Window.ObservedAt) ||
		r.Storage.ObservedAt.Before(r.Bridge.ObservedAt) ||
		!sameResumeBridge(s.health.RecoveryInput.Bridge, r.Bridge) ||
		!r.Bridge.MatchesBackup(s.health.RecoveryInput.Completed, r.Window.ReplicaSet, now) ||
		r.RecordedAt.Before(r.Storage.ObservedAt) || !timestampAtLeast(r.Storage.ClusterTime, r.Window.ClusterTime) ||
		!matchesResumedStorage(outcome.State.Storage, r.Storage, now) {
		return false
	}
	pending, err := recoveredWindowState(s.health.RecoveryInput, outcome.State.Storage.Epoch, r.Window, s.health.RecoveryInput.Window.ReplicaSet, now)
	return err == nil && !pending
}

// Later boot stages are available only during concrete completion of the
// recovered boot, with the exact durable and still-fresh recovery observation.
func (s *maintenanceResumeSession) serviceResumeBootStage(now time.Time) bool {
	if s == nil || s.bootJournal == nil {
		return false
	}
	if s.bootJournal.next == 11 {
		return true
	}
	return s.bootCompletionAttempted && (s.bootJournal.next == 12 || s.bootJournal.next == 13) &&
		s.currentCompletionHealth(now)
}

// This completes only the new boot journal. The maintenance journal is still
// open, and ordinary automation continues to refuse until explicit maintenance
// completion has been verified. Failed partial records are never adopted.
func (s *maintenanceResumeSession) completeRecoveredBoot(ctx context.Context) (BootStartResult, error) {
	fail := func() (BootStartResult, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return BootStartResult{}, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil || !s.currentCompletionHealth(walltime.Now()) ||
		s.engineAuthority == nil || s.bootJournal == nil || s.bootJournal.resume != s {
		return fail()
	}
	s.mu.Lock()
	if s.bootCompletionAttempted || s.bootCompleted != nil || s.bootJournal.next != 11 || len(s.journal.records) != 13 {
		s.mu.Unlock()
		return fail()
	}
	s.bootCompletionAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	// record runs the boot authority's fence, a full live revalidation, right
	// before it writes. Running it separately first only spent the 30 s of the
	// final health reading (live attempt 186 finished with 4 s left).
	a, journal := s.engineAuthority, s.bootJournal
	health := s.completionHealth.Health.Health
	if !a.readyToRecord(s) || !s.currentCompletionHealth(walltime.Now()) ||
		journal.record(ctx, bootStep{Step: "health", Manager: a.manager, Health: &health, ObservedAt: walltime.Now()}) != nil ||
		s.checkResumedServices(ctx) != nil || !a.readyToRecord(s) || !s.currentCompletionHealth(walltime.Now()) {
		return fail()
	}
	completedAt := walltime.Now()
	if journal.record(ctx, bootStep{Step: "complete", Manager: a.manager, ObservedAt: completedAt}) != nil ||
		journal.revalidate() != nil ||
		verifyBootHistory(journal.child, s.bootID, s.native.proof.SHA256(), s.expected.engine, walltime.Now()) != nil ||
		s.checkResumedServices(ctx) != nil || !s.currentCompletionHealth(walltime.Now()) {
		return fail()
	}
	result := BootStartResult{"HostBootStartResultV1", s.bootID, s.native.proof.SHA256(), s.expected.engine.SHA256(),
		slices.Clone(a.loads), slices.Clone(a.completed), health, completedAt}
	s.bootCompleted = &result
	return result, nil
}
