// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func completionHealthFixture(t *testing.T) (*maintenanceResumeSession, time.Time) {
	t.Helper()
	s, proof, at := completionRecoveryFixture(t)
	health := *s.recovered
	health.Health.ObservedAt = at
	health.Window.ObservedAt, health.Window.Backup.ObservedAt = at.Add(time.Millisecond), at.Add(time.Millisecond)
	health.Bridge.ObservedAt, health.Bridge.Backup.ObservedAt = at.Add(2*time.Millisecond), at.Add(2*time.Millisecond)
	health.Storage.ObservedAt = at.Add(3 * time.Millisecond)
	health.RecordedAt = at.Add(4 * time.Millisecond)
	r := maintenanceResumeCompletionHealth{"HostMaintenanceResumeCompletionHealthV1", proof, health, health.RecordedAt}
	if s.journal.append(context.Background(), "completion-health", r, r.RecordedAt) != nil {
		t.Fatal("completion health")
	}
	s.completionHealth = &r
	return s, r.RecordedAt
}

func TestMaintenanceResumeCompletionHealthGatesLateBootStages(t *testing.T) {
	s, now := completionHealthFixture(t)
	if !s.currentCompletionHealth(now) {
		t.Fatal("fresh post-verification health refused")
	}
	s.bootJournal = &bootJournal{}
	for _, stage := range []int{12, 13} {
		s.bootJournal.next = stage
		s.bootCompletionAttempted = false
		if s.serviceResumeBootStage(now) {
			t.Fatal("late boot observation without completion custody")
		}
		s.bootCompletionAttempted = true
		if !s.serviceResumeBootStage(now) {
			t.Fatal("fresh guarded completion stage refused")
		}
		if s.serviceResumeBootStage(now.Add(31 * time.Second)) {
			t.Fatal("aged completion health accepted")
		}
	}
	if noMaintenanceFence(s.root) || len(s.journal.records) != 13 || s.bootCompleted != nil {
		t.Fatal("health alone released fence or completed boot")
	}
}

func TestMaintenanceResumeCompletionHealthRejectsRehashedDrift(t *testing.T) {
	s, now := completionHealthFixture(t)
	original := *s.completionHealth
	for name, mutate := range map[string]func(*maintenanceResumeCompletionHealth){
		"schema": func(r *maintenanceResumeCompletionHealth) { r.Schema = "unknown" },
		"before provider check": func(r *maintenanceResumeCompletionHealth) {
			r.Health.Health.ObservedAt = r.Recovery.Boundary.CompletedAt.Add(-time.Nanosecond)
		},
		"wrong request": func(r *maintenanceResumeCompletionHealth) { r.Health.RequestSHA256 = "foreign" },
		"wrong proof":   func(r *maintenanceResumeCompletionHealth) { r.Recovery.HealthSHA256 = "foreign" },
		"lost primary": func(r *maintenanceResumeCompletionHealth) {
			r.Health.Health.PrimaryAvailable = false
		},
		"TLS expired": func(r *maintenanceResumeCompletionHealth) { r.Health.Health.EffectiveTLSExpiresAt = now },
		"epoch":       func(r *maintenanceResumeCompletionHealth) { r.Health.Storage.Epoch.Increment++ },
		"window":      func(r *maintenanceResumeCompletionHealth) { r.Health.Window.End.Seconds-- },
		"chunks":      func(r *maintenanceResumeCompletionHealth) { r.Health.Window.Chunks-- },
		"bytes":       func(r *maintenanceResumeCompletionHealth) { r.Health.Window.Bytes-- },
		"clock":       func(r *maintenanceResumeCompletionHealth) { r.Health.Window.ClusterTime.Seconds-- },
	} {
		t.Run(name, func(t *testing.T) {
			r := original
			mutate(&r)
			s.completionHealth = &r
			raw, _ := json.Marshal(r)
			var record maintenanceResumeRecord
			if !decodeAutomationRecord(s.journal.records[12].data, &record) {
				t.Fatal("wrapper")
			}
			record.Payload = raw
			wrapper, _ := json.Marshal(record)
			if s.journal.child.WriteFile(resumeStepName(12), wrapper, 0600) != nil {
				t.Fatal("rewrite")
			}
			s.journal.records[12].data = wrapper
			if s.journal.revalidate() != nil {
				t.Fatal("fixture structure")
			}
			if s.currentCompletionHealth(now) || noMaintenanceFence(s.root) {
				t.Fatal("rehashed invalid completion sample accepted")
			}
		})
	}
}

func TestMaintenanceResumeCompletionHealthRequiresNativeCustody(t *testing.T) {
	s, proof, _ := completionRecoveryFixture(t)
	before, _ := json.Marshal(s.recovered)
	if got, err := s.observeCompletionHealth(context.Background(), proof); err == nil || got.Schema != "" ||
		!s.failed || s.completionHealth != nil || len(s.journal.records) != 12 {
		t.Fatal("provider proof alone obtained completion health")
	}
	after, _ := json.Marshal(s.recovered)
	if string(before) != string(after) || noMaintenanceFence(s.root) {
		t.Fatal("failure rewrote history or released fence")
	}
}

func TestMaintenanceResumeFreshCompletionHealthCannotCompleteBootAlone(t *testing.T) {
	s, now := completionHealthFixture(t)
	if !s.currentCompletionHealth(now) {
		t.Fatal("valid fixture")
	}
	if result, err := s.completeRecoveredBoot(context.Background()); err == nil || result.Schema != "" ||
		!s.failed || s.bootCompleted != nil || len(s.journal.records) != 13 || noMaintenanceFence(s.root) {
		t.Fatal("durable fresh proofs alone completed boot or released fence")
	}
}
