// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"maps"
	"testing"
	"time"
)

func completedResumeFixture(t *testing.T, refresh ...bool) (*maintenanceResumeSession, maintenanceResumeCompleted, time.Time) {
	t.Helper()
	s, now := verifiedResumeHistoryFixture(t)
	if len(refresh) == 1 && refresh[0] {
		// Insert a real refresh between recovered-health and completion-health.
		// The test rebuilds the latter record under the newly selected request.
		if s.journal.child.Remove(resumeStepName(12)) != nil {
			t.Fatal("remove final fixture stage")
		}
		s.journal.records = s.journal.records[:12]
		at := s.recovered.RecordedAt.Add(time.Second)
		next := nextResumeRefresh(t, s.request, at)
		if s.journal.recordRefresh(context.Background(), s.request, next, at) != nil {
			t.Fatal("refresh fixture")
		}
		s.request = next
		s.completionHealth.Recovery.RequestSHA256 = next.SHA256()
		s.completionHealth.Health.RequestSHA256 = next.SHA256()
		if s.journal.append(context.Background(), "completion-health", s.completionHealth, s.completionHealth.RecordedAt) != nil {
			t.Fatal("refreshed completion health")
		}
	}
	boot, digest, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now)
	records, ok := resumePrerequisiteDigests(s.journal)
	if err != nil || !ok {
		t.Fatal("completion prerequisites", err)
	}
	now = now.Add(time.Millisecond)
	completed := maintenanceResumeCompleted{"HostMaintenanceResumeCompletedV1", s.request.review.OperationID, s.bootID,
		s.request.SHA256(), maintenanceDigest(s.history.stopped.stopSealFile.data), digest, boot, records, now}
	if s.journal.append(context.Background(), "complete", completed, now) != nil {
		t.Fatal("completion fixture")
	}
	return s, completed, now
}

func TestMaintenanceResumeCompletionIncludesEveryAuthorizationRefresh(t *testing.T) {
	s, completed, now := completedResumeFixture(t, true)
	if _, err := verifyCompletedMaintenanceResume(context.Background(), s.journal, s.history, s.expected, now); err != nil ||
		completed.Records[resumeRefreshName(0)] != maintenanceDigest(s.journal.refreshes[0].data) {
		t.Fatal("continuous request refresh lost", err)
	}
	delete(completed.Records, resumeRefreshName(0))
	rewriteResumeRecord(t, s.journal, 13, completed, completed.RecordedAt)
	if _, err := verifyCompletedMaintenanceResume(context.Background(), s.journal, s.history, s.expected, now); err == nil {
		t.Fatal("seal omitted an authorization refresh")
	}
}

func TestMaintenanceResumeCompletionVerifiesSealedFullHistory(t *testing.T) {
	s, expected, now := completedResumeFixture(t)
	for _, at := range []time.Time{now, now.Add(time.Hour)} {
		result, err := verifyCompletedMaintenanceResume(context.Background(), s.journal, s.history, s.expected, at)
		if err != nil || result.RequestSHA256 != expected.RequestSHA256 || !sameResumeBootResult(result.Boot, expected.Boot) ||
			!maps.Equal(result.Records, expected.Records) {
			t.Fatal("valid completed history refused", err)
		}
	}
	j, err := readMaintenanceResumeJournal(s.root, s.request.review.OperationID, s.bootID, true)
	if err != nil {
		t.Fatal("complete reopen", err)
	}
	defer j.close()
	if _, err := verifyCompletedMaintenanceResume(context.Background(), j, s.history, s.expected, now.Add(time.Hour)); err != nil {
		t.Fatal("reopened complete history", err)
	}
	if _, err := readMaintenanceResumeJournal(s.root, s.request.review.OperationID, s.bootID, false); err == nil {
		t.Fatal("completed journal accepted as open prefix")
	}
}

func TestMaintenanceResumeCompletionRejectsRehashedSealChanges(t *testing.T) {
	s, good, now := completedResumeFixture(t)
	for name, mutate := range map[string]func(*maintenanceResumeCompleted){
		"schema":        func(r *maintenanceResumeCompleted) { r.Schema = "unknown" },
		"operation":     func(r *maintenanceResumeCompleted) { r.OperationID = "foreign" },
		"boot":          func(r *maintenanceResumeCompleted) { r.BootID = priorBootID },
		"request":       func(r *maintenanceResumeCompleted) { r.RequestSHA256 = "foreign" },
		"stop seal":     func(r *maintenanceResumeCompleted) { r.StopSealSHA256 = "foreign" },
		"boot journal":  func(r *maintenanceResumeCompleted) { r.BootJournalSHA256 = "foreign" },
		"boot result":   func(r *maintenanceResumeCompleted) { r.Boot.Health.PrimaryAvailable = false },
		"missing stage": func(r *maintenanceResumeCompleted) { delete(r.Records, resumeStepName(3)) },
		"extra stage":   func(r *maintenanceResumeCompleted) { r.Records["unknown.json"] = r.StopSealSHA256 },
		"changed hash":  func(r *maintenanceResumeCompleted) { r.Records[resumeStepName(3)] = r.StopSealSHA256 },
		"before boot":   func(r *maintenanceResumeCompleted) { r.RecordedAt = r.Boot.CompletedAt.Add(-time.Nanosecond) },
		"aged health":   func(r *maintenanceResumeCompleted) { r.RecordedAt = now.Add(31 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			bad.Records = maps.Clone(good.Records)
			mutate(&bad)
			rewriteResumeRecord(t, s.journal, 13, bad, bad.RecordedAt)
			// "Before boot" can remain after the preceding completion-health
			// record, so the structural chain is still valid.
			if s.journal.revalidate() != nil {
				t.Fatal("fixture structure")
			}
			if _, err := verifyCompletedMaintenanceResume(context.Background(), s.journal, s.history, s.expected, now.Add(time.Hour)); err == nil {
				t.Fatal("changed seal accepted")
			}
		})
	}
}

func TestMaintenanceResumeCompletionWriterRequiresLiveNativeCustody(t *testing.T) {
	s, now := verifiedResumeHistoryFixture(t)
	boot, _, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now)
	if err != nil {
		t.Fatal("fixture", err)
	}
	s.bootCompleted = &boot
	s.bootJournal = &bootJournal{next: 13}
	if got, err := s.finishResumedMaintenance(context.Background()); err == nil || got.Schema != "" ||
		!s.failed || len(s.journal.records) != 13 || noMaintenanceFence(s.root) {
		t.Fatal("historical evidence alone wrote completion")
	}
}
