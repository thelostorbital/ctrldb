// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func TestEngineFenceTransfersDirectlyToFirstScript(t *testing.T) {
	c, _, now := stageFixture(t)
	c.active = engineStartStep
	id := c.record.Request.Scripts[0]
	if _, err := c.StartStep(context.Background(), id, now); err == nil || c.active != engineStartStep {
		t.Fatal("public step entry bypassed engine fence")
	}
	c.mu.Lock()
	attempt, err := c.startStepLocked(context.Background(), id, now, engineStartStep)
	c.mu.Unlock()
	if err != nil || c.active != id || attempt.Script().ID() != id {
		t.Fatal("fence transfer failed", err)
	}
	if verifyEngineRecord(c.root, attempt.recordName, attempt.record, attempt.identity) != nil {
		t.Fatal("attempt not durable")
	}
	if _, err := c.StartStep(context.Background(), id, now); err == nil {
		t.Fatal("transferred fence allowed competing attempt")
	}
}

func TestFailedEngineFenceTransferNeverUnlocksOrOverwrites(t *testing.T) {
	c, _, now := stageFixture(t)
	c.active = engineStartStep
	id := c.record.Request.Scripts[0]
	name := "operation-" + c.record.Request.OperationID + "-" + id + ".attempt.json"
	if err := c.root.WriteFile(name, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	_, err := c.startStepLocked(context.Background(), id, now, engineStartStep)
	c.mu.Unlock()
	if err == nil || c.active == "" {
		t.Fatal("ambiguous attempt unlocked operation")
	}
	data, err := c.root.ReadFile(name)
	if err != nil || string(data) != "existing" {
		t.Fatal("old attempt replaced")
	}
	if _, err := c.StartStep(context.Background(), id, now); err == nil {
		t.Fatal("failed transfer permitted replay")
	}
}

func TestAttemptEvidenceCannotChangeBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"bytes", "replacement", "mode", "missing"} {
		t.Run(fault, func(t *testing.T) {
			c, _, now := stageFixture(t)
			a, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "bytes":
				err = c.root.WriteFile(a.recordName, []byte("{}"), 0600)
			case "replacement":
				err = c.root.Rename(a.recordName, "original-attempt.json")
				if err == nil {
					err = c.root.WriteFile(a.recordName, a.record, 0600)
				}
			case "mode":
				err = c.root.Chmod(a.recordName, 0644)
			case "missing":
				err = c.root.Remove(a.recordName)
			}
			if err != nil {
				t.Fatal(err)
			}
			copied := a
			if _, err := a.BeginDispatch(context.Background(), now); err == nil {
				t.Fatal("changed attempt admitted dispatch")
			}
			if _, err := copied.BeginDispatch(context.Background(), now); err == nil || c.active == "" {
				t.Fatal("changed attempt retried or unlocked")
			}
		})
	}
}

// This tests the phase/record boundary only. It does not fabricate the native
// process, socket, volume or engine API proofs required by PrepareFirstJob.
func TestJobPhaseRequiresOriginalAdmission(t *testing.T) {
	for _, fault := range []string{"", "bytes", "replacement", "mode", "missing", "active", "script"} {
		t.Run(fault, func(t *testing.T) {
			f, installed, _ := startAuthorityFixture(t)
			if !installed.state.validEngineStepLocked() {
				t.Fatal("initial engine fence rejected")
			}
			data := []byte(`{"schema":"synthetic-admission"}`)
			name := "engine.job.admission.json"
			if err := f.claim.root.WriteFile(name, data, 0600); err != nil {
				t.Fatal(err)
			}
			identity, err := f.claim.root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			s := installed.state
			s.jobStep, s.jobAdmission, s.jobIdentity = f.claim.record.Request.Scripts[0], data, identity
			f.claim.active = s.jobStep
			switch fault {
			case "bytes":
				err = f.claim.root.WriteFile(name, []byte("{}"), 0600)
			case "replacement":
				err = f.claim.root.Rename(name, "original-admission.json")
				if err == nil {
					err = f.claim.root.WriteFile(name, data, 0600)
				}
			case "mode":
				err = f.claim.root.Chmod(name, 0644)
			case "missing":
				err = f.claim.root.Remove(name)
			case "active":
				f.claim.active = engineStartStep
			case "script":
				s.jobStep = "other-script"
				f.claim.active = s.jobStep
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.validEngineStepLocked() != (fault == "") {
				t.Fatal("incorrect admission custody", fault)
			}
		})
	}
}

func TestEngineConfigurationIsNotJobInputAuthority(t *testing.T) {
	f, _, _ := startAuthorityFixture(t)
	inputs := f.staged.inputs
	if inputs.jobInputs {
		t.Fatal("engine configuration marked as job inputs")
	}
	if _, err := inputs.AuthorizeCreation(context.Background(), Attempt{}, hostdocker.Job{}, time.Now().UTC()); err == nil {
		t.Fatal("engine configuration authorized job")
	}
	var empty *EngineObservation
	for _, r := range []*EngineObservation{empty, {}, {admissionAttempted: true}, {closed: true}} {
		if _, err := r.PrepareFirstJob(context.Background(), inputs); err == nil {
			t.Fatal("missing native proof admitted job")
		}
		if _, err := r.PrepareFirstJob(context.Background(), &StagedInputs{jobInputs: true}); err == nil {
			t.Fatal("fabricated input marker replaced native proof")
		}
	}
	if _, err := f.claim.root.Stat("engine.job.intent.json"); !os.IsNotExist(err) {
		t.Fatal("refused admission wrote intent")
	}
}

func TestEngineJobInvalidBoundsAndSingleUseFailure(t *testing.T) {
	// No backend connection or native authority is fabricated. A failed gateway
	// admission still consumes the execution handle, preventing caller retries.
	state := &engineJob{gateway: &hostdocker.JobGateway{}, authority: &creationAuthority{}}
	job := &EngineJob{state: state}
	for _, maximum := range []time.Duration{0, -time.Second, 6 * time.Minute} {
		if _, err := job.Run(context.Background(), maximum); err == nil || state.consumed {
			t.Fatal("invalid observation bound consumed job")
		}
	}
	if _, err := job.Run(context.Background(), time.Second); err == nil || !state.consumed {
		t.Fatal("failed dispatch left handle reusable")
	}
	copied := *job
	if _, err := copied.Run(context.Background(), time.Second); err == nil || state.authority.consumed {
		t.Fatal("copied failed handle reached authority")
	}
}

func TestJobAdmissionAndForwardingRequireMongoReadiness(t *testing.T) {
	c, m, now := stageFixture(t)
	inputs := stageAsTestUser(t, c, m, now)
	for _, fault := range []string{"missing", "empty", "foreign engine", "copied service"} {
		t.Run(fault, func(t *testing.T) {
			r := &EngineObservation{record: []byte("engine evidence"), imageResult: []byte("image evidence")}
			switch fault {
			case "empty":
				r.mongoReady = &ReadyMongo{}
			case "foreign engine":
				r.mongoReady = &ReadyMongo{service: &StartedMongo{engine: &EngineObservation{}}}
			case "copied service":
				service := &StartedMongo{engine: r}
				copied := *service
				r.mongoStarted = service
				r.mongoReady = &ReadyMongo{service: &copied}
			}
			if _, err := r.PrepareFirstJob(context.Background(), inputs); err == nil {
				t.Fatal("unready service admitted initialization")
			}
			if r.revalidateForJobs(context.Background()) == nil {
				t.Fatal("unready service permitted gateway forwarding")
			}
			if r.admissionAttempted {
				t.Fatal("readiness refusal consumed job admission")
			}
			for _, name := range []string{"engine.job.intent.json", "engine.job.admission.json"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("readiness refusal wrote admission")
				}
			}
		})
	}
}
