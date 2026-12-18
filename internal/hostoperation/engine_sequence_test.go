// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"os"
	"testing"
	"time"
)

// This fixture proves only durable sequencing on a real temporary filesystem.
// It does not simulate native Mongo readiness or claim real provider cleanup.
func sequenceFixture(t *testing.T) *engineJob {
	t.Helper()
	a, r, data := completionAuthorityFixture(t, true)
	if err := a.RecordCompleted(context.Background(), r, data); err != nil {
		t.Fatal(err)
	}
	a.cleanupIntent = true
	if err := a.RecordCleaned(context.Background(), hostdocker.CleanupReceipt{Schema: "HostContainerCleanupV1", Completion: r, ObservedAt: time.Now().UTC(), ContainerAbsent: true}); err != nil {
		t.Fatal(err)
	}
	c := a.staged.claim
	admission := []byte(`{"schema":"synthetic-original-admission"}`)
	if err := c.root.WriteFile("engine.job.admission.json", admission, 0600); err != nil {
		t.Fatal(err)
	}
	identity, err := c.root.Lstat("engine.job.admission.json")
	if err != nil {
		t.Fatal(err)
	}
	installed := &engineInstallation{staged: &StagedEngine{inputs: a.staged}, jobStep: a.job.Request().ScriptID, jobAdmission: admission, jobIdentity: identity}
	owner := &EngineObservation{installed: &InstalledEngine{state: installed}}
	jobs, err := renderJobSequence(a.job, c.record.Request.Scripts)
	if err != nil {
		t.Fatal(err)
	}
	state := &engineJob{owner: owner, inputs: a.staged, job: a.job, jobs: jobs, authority: a, finished: true}
	owner.currentJob = state
	return state
}

func TestFollowingAdmissionRequiresOriginalCompletionAndCleanup(t *testing.T) {
	for _, fault := range []string{"none", "unfinished script", "missing cleanup", "completion replaced", "cleanup changed", "admission changed", "wrong step", "existing attempt", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			s := sequenceFixture(t)
			c := s.inputs.claim
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "unfinished script":
				s.authority.scriptVerified = false
			case "missing cleanup":
				s.authority.cleaned = nil
			case "completion replaced":
				e := s.authority.completionEvidence
				if err := c.root.Rename(e.name, "old-completion.json"); err != nil {
					t.Fatal(err)
				}
				if err := c.root.WriteFile(e.name, e.data, 0600); err != nil {
					t.Fatal(err)
				}
			case "cleanup changed":
				if err := c.root.WriteFile(s.authority.cleanupEvidence.name, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "admission changed":
				if err := c.root.Chmod("engine.job.admission.json", 0644); err != nil {
					t.Fatal(err)
				}
			case "wrong step":
				c.active = "mdb-pbm-init"
			case "existing attempt":
				if err := c.root.WriteFile("operation-"+c.record.Request.OperationID+"-mdb-root-init.attempt.json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			c.mu.Lock()
			attempt, err := s.admitNextLocked(ctx)
			c.mu.Unlock()
			if (err == nil) != (fault == "none") {
				t.Fatalf("unexpected admission: %v", err)
			}
			if c.active == "" {
				t.Fatal("transition released claim")
			}
			if _, err := c.StartStep(context.Background(), "mdb-root-init", time.Now().UTC()); err == nil {
				t.Fatal("public step bypassed fence")
			}
			if fault == "none" {
				if attempt.Script().ID() != "mdb-root-init" || c.active != "mdb-root-init" || !s.owner.installed.state.validEngineStepLocked() {
					t.Fatal("next step not durably bound")
				}
				if err := c.root.Chmod(s.authority.cleanupEvidence.name, 0644); err != nil {
					t.Fatal(err)
				}
				if s.owner.installed.state.validEngineStepLocked() {
					t.Fatal("changed predecessor cleanup accepted")
				}
			} else if _, err := c.root.Lstat(jobAdmissionName(1, "mdb-root-init")); !os.IsNotExist(err) {
				t.Fatal("failed transition published admission")
			}
		})
	}
}

func TestNextDoesNotReplaceNativeReadinessOrPermitReplay(t *testing.T) {
	s := sequenceFixture(t)
	job := &EngineJob{state: s}
	s.finished = false
	if _, err := job.Next(context.Background()); err == nil || s.nextAttempted {
		t.Fatal("unfinished job advanced")
	}
	s.finished = true
	// There is no native engine/process/socket/readiness proof in this fixture.
	if _, err := job.Next(context.Background()); err == nil || !s.nextAttempted {
		t.Fatal("journal-only evidence replaced live readiness")
	}
	copy := *job
	if _, err := copy.Next(context.Background()); err == nil {
		t.Fatal("failed next-step attempt replayed")
	}
	if _, err := s.inputs.claim.root.Lstat("engine.job.mdb-root-init.intent.json"); !os.IsNotExist(err) {
		t.Fatal("readiness refusal wrote transition intent")
	}
}

func TestOrderedStepRejectsSkipWrongPredecessorAndPublicAdvance(t *testing.T) {
	for _, fault := range []string{"valid root", "valid pbm", "skip", "wrong predecessor", "wrong script", "negative", "past end"} {
		t.Run(fault, func(t *testing.T) {
			c, _, now := stageFixture(t)
			index := 1
			previous := "mdb-rs-init"
			next := "mdb-root-init"
			c.active = previous
			switch fault {
			case "valid pbm":
				index = 2
				previous = "mdb-root-init"
				next = "mdb-pbm-init"
				c.active = previous
			case "skip":
				index = 2
				next = "mdb-pbm-init"
			case "wrong predecessor":
				previous = ""
			case "wrong script":
				next = "mdb-pbm-init"
			case "negative":
				index = -1
			case "past end":
				index = 3
			}
			if _, err := c.StartStep(context.Background(), next, now); err == nil {
				t.Fatal("public advancement accepted")
			}
			c.mu.Lock()
			_, err := c.startOrderedStepLocked(context.Background(), next, now, previous, index)
			c.mu.Unlock()
			valid := fault == "valid root" || fault == "valid pbm"
			if (err == nil) != valid {
				t.Fatalf("incorrect order validation: %v", err)
			}
			if c.active == "" {
				t.Fatal("claim fence cleared")
			}
		})
	}
}
