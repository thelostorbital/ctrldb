// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumeCompletionHealth struct {
	Schema     string                              `json:"schema"`
	Recovery   maintenanceResumeCompletionRecovery `json:"recovery"`
	Health     maintenanceRecoveredHealth          `json:"health"`
	RecordedAt time.Time                           `json:"recordedAt"`
}

func (s *maintenanceResumeSession) validCompletionHealth(r maintenanceResumeCompletionHealth, now time.Time) bool {
	if s == nil || s.recovered == nil || r.Schema != "HostMaintenanceResumeCompletionHealthV1" ||
		!s.validCompletionRecovery(r.Recovery, now) || !s.validRecoveredObservation(r.Health, now) ||
		r.Health.RequestSHA256 != s.request.SHA256() ||
		r.Health.Health.ObservedAt.Before(r.Recovery.Boundary.CompletedAt) ||
		r.Health.RecordedAt.Before(s.recovered.RecordedAt) || r.RecordedAt.Before(r.Health.RecordedAt) ||
		!databaseHealthFresh(r.RecordedAt, now) {
		return false
	}
	// The freshly sampled index may have advanced during provider reads. It
	// must retain at least the coverage and byte count the controller verified.
	old, current := s.recovered.Window, r.Health.Window
	return timestampAtLeast(current.End, old.End) && timestampAtLeast(current.ClusterTime, old.ClusterTime) &&
		current.Chunks >= old.Chunks && current.Bytes >= old.Bytes
}

func (s *maintenanceResumeSession) currentCompletionHealth(now time.Time) bool {
	if s == nil || s.completionHealth == nil || s.journal == nil || len(s.journal.records) < 13 ||
		s.journal.revalidate() != nil {
		return false
	}
	request, err := s.journal.requestAtStage(12)
	raw, marshalErr := json.Marshal(s.completionHealth)
	var record maintenanceResumeRecord
	return err == nil && marshalErr == nil && request.SHA256() == s.completionHealth.Health.RequestSHA256 &&
		decodeAutomationRecord(s.journal.records[12].data, &record) && bytes.Equal(record.Payload, raw) &&
		record.RecordedAt.Equal(s.completionHealth.RecordedAt) &&
		s.validCompletionHealth(*s.completionHealth, now)
}

// A separate bounded probe follows final provider verification. The earlier
// recovered-health record remains immutable and still identifies the exact
// window whose home/DR bytes were independently checked by the controller.
func (s *maintenanceResumeSession) observeCompletionHealth(ctx context.Context, proof maintenanceResumeCompletionRecovery) (maintenanceResumeCompletionHealth, error) {
	fail := func() (maintenanceResumeCompletionHealth, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceResumeCompletionHealth{}, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil || !s.validCompletionRecovery(proof, walltime.Now()) {
		return fail()
	}
	s.mu.Lock()
	if s.completionHealthAttempted || s.completionHealth != nil || len(s.journal.records) != 12 ||
		s.bootJournal == nil || s.bootJournal.next != 11 {
		s.mu.Unlock()
		return fail()
	}
	s.completionHealthAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	health, pending, err := s.readRecoveredHealth(ctx)
	if err != nil || pending || s.checkResumedServices(ctx) != nil {
		return fail()
	}
	result := maintenanceResumeCompletionHealth{"HostMaintenanceResumeCompletionHealthV1", proof, health, walltime.Now()}
	if !s.validCompletionHealth(result, walltime.Now()) ||
		s.journal.append(ctx, "completion-health", result, result.RecordedAt) != nil ||
		s.checkResumedServices(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	s.completionHealth = &result
	if !s.currentCompletionHealth(walltime.Now()) {
		return fail()
	}
	return result, nil
}
