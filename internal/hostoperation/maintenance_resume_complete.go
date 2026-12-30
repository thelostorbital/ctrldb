// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumeCompleted struct {
	Schema            string            `json:"schema"`
	OperationID       string            `json:"operationId"`
	BootID            string            `json:"bootId"`
	RequestSHA256     string            `json:"requestSHA256"`
	StopSealSHA256    string            `json:"stopSealSHA256"`
	BootJournalSHA256 string            `json:"bootJournalSHA256"`
	Boot              BootStartResult   `json:"boot"`
	Records           map[string]string `json:"records"`
	RecordedAt        time.Time         `json:"recordedAt"`
}

func resumePrerequisiteDigests(j *maintenanceResumeJournal) (map[string]string, bool) {
	if j == nil || (len(j.records) != 13 && len(j.records) != 14) || len(j.refreshes) > 64 || j.revalidate() != nil {
		return nil, false
	}
	result := make(map[string]string, 13+len(j.refreshes))
	for index := range 13 {
		result[resumeStepName(index)] = maintenanceDigest(j.records[index].data)
	}
	for index, record := range j.refreshes {
		result[resumeRefreshName(index)] = maintenanceDigest(record.data)
	}
	return result, true
}

func sameResumeBootResult(left, right BootStartResult) bool {
	a, err := json.Marshal(left)
	b, other := json.Marshal(right)
	return err == nil && other == nil && bytes.Equal(a, b)
}

// Verification is historical and read-only. A completion seal cannot select
// its own resources or replace verification of the thirteen prerequisites.
func verifyCompletedMaintenanceResume(ctx context.Context, j *maintenanceResumeJournal, history *maintenanceResumeHistory,
	expected maintenanceResumeInputs, now time.Time) (maintenanceResumeCompleted, error) {
	fail := func() (maintenanceResumeCompleted, error) { return maintenanceResumeCompleted{}, ErrMaintenanceRequest }
	if j == nil || len(j.records) != 14 || j.revalidate() != nil || history == nil ||
		history.stopped == nil || history.stopped.stopSealFile == nil {
		return fail()
	}
	var wrapper maintenanceResumeRecord
	var completed maintenanceResumeCompleted
	if !decodeAutomationRecord(j.records[13].data, &wrapper) || !decodeAutomationRecord(wrapper.Payload, &completed) ||
		completed.Schema != "HostMaintenanceResumeCompletedV1" || completed.OperationID != j.operation ||
		completed.BootID != j.bootID || completed.RecordedAt != wrapper.RecordedAt ||
		completed.StopSealSHA256 != maintenanceDigest(history.stopped.stopSealFile.data) {
		return fail()
	}
	request, err := j.requestAtStage(13)
	records, ok := resumePrerequisiteDigests(j)
	if err != nil || !ok || completed.RequestSHA256 != request.SHA256() || !maps.Equal(completed.Records, records) {
		return fail()
	}
	boot, digest, err := verifyMaintenanceResumeHistory(ctx, j, history, expected, now)
	if err != nil || completed.BootJournalSHA256 != digest || !sameResumeBootResult(completed.Boot, boot) {
		return fail()
	}
	return completed, nil
}

// Only the retained live session can write the terminal record. The record
// acknowledges already completed recovery; it starts nothing and never clears
// or deletes either journal. Ordinary actors still need their own fresh native
// admission and released cloud ownership after the controller closes its run.
func (s *maintenanceResumeSession) finishResumedMaintenance(ctx context.Context) (maintenanceResumeCompleted, error) {
	fail := func() (maintenanceResumeCompleted, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceResumeCompleted{}, ErrMaintenanceRequest
	}
	// The live owner and both services are checked right before the record is
	// written, below. Here only the retained local state is.
	if s == nil || s.revalidateLocal(ctx) != nil || !s.currentCompletionHealth(walltime.Now()) ||
		s.bootCompleted == nil || s.bootJournal == nil || s.bootJournal.next != 13 {
		return fail()
	}
	s.mu.Lock()
	if s.completionAttempted || len(s.journal.records) != 13 {
		s.mu.Unlock()
		return fail()
	}
	s.completionAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	boot, digest, err := verifyMaintenanceResumeHistory(ctx, s.journal, s.history, s.expected, walltime.Now())
	records, ok := resumePrerequisiteDigests(s.journal)
	if err != nil || !ok || !sameResumeBootResult(*s.bootCompleted, boot) ||
		s.checkResumedServices(ctx) != nil || !s.currentCompletionHealth(walltime.Now()) {
		return fail()
	}
	completed := maintenanceResumeCompleted{"HostMaintenanceResumeCompletedV1", s.request.review.OperationID, s.bootID,
		s.request.SHA256(), maintenanceDigest(s.history.stopped.stopSealFile.data), digest, boot, records, walltime.Now()}
	if s.journal.append(ctx, "complete", completed, completed.RecordedAt) != nil {
		return fail()
	}
	result, err := verifyCompletedMaintenanceResume(ctx, s.journal, s.history, s.expected, walltime.Now())
	if err != nil {
		return fail()
	}
	return result, nil
}
