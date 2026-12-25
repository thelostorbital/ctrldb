// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// StartedPBM proves only the original agent process/configuration. Heartbeat,
// backup protection and terminal claim release require separate verification.
type StartedPBM struct {
	inputs    *StagedPBMInputs
	started   hostdocker.StartedPBMService
	authority *pbmServiceAuthority
}

func (s *StartedPBM) Revalidate(ctx context.Context) error {
	_, err := s.revalidateWithStage(ctx)
	return err
}

// The phase is a fixed diagnostic, never authority or provider error text.
// Every Revalidate caller retains the same checks and errors.
// A suffix reports context state at refusal, not proof of the failure cause.
func (s *StartedPBM) revalidateWithStage(ctx context.Context) (stage string, err error) {
	stage = "inputs"
	defer func() {
		if err != nil && ctx != nil {
			switch ctx.Err() {
			case context.DeadlineExceeded:
				stage += "-deadline"
			case context.Canceled:
				stage += "-cancelled"
			}
		}
	}()
	if s == nil || ctx == nil || s.inputs == nil || s.authority == nil || s.inputs.Verify(ctx, walltime.Now()) != nil {
		return stage, errPBMInputs
	}
	stage = "inspection"
	inspected := time.Now()
	r, err := s.started.InspectRunning(ctx)
	phaseSince(ctx, "pbm-inspect", inspected)
	if err != nil {
		return stage, errEngineInstall
	}
	stage = "process"
	if s.authority.running == nil || r.Creation != s.authority.running.Creation || r.PID != s.authority.running.PID || !r.ProviderStartedAt.Equal(s.authority.running.ProviderStartedAt) {
		return stage, errEngineInstall
	}
	stage = "records"
	c := s.inputs.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := s.authority.verifyRecordsLocked(); err != nil {
		return stage, err
	}
	return "", nil
}

// StartPBM consumes a distinct, durable admission after the final successful
// script and verified cleanup. The continuous final-script fence is retained;
// this does not reset it or expose any unguarded engine capability.
func (j *EngineJob) StartPBM(ctx context.Context, inputs *StagedPBMInputs) (*StartedPBM, error) {
	if j == nil || j.state == nil || ctx == nil || inputs == nil || inputs.inputs == nil {
		return nil, errEngineInstall
	}
	s := j.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pbmAttempted || !s.finished || s.owner == nil || s.inputs == nil || s.inputs.claim == nil || s.gateway == nil || s.authority == nil || s.index != 2 || len(s.jobs) != 3 {
		return nil, errEngineInstall
	}
	r := s.owner
	if r.installed == nil || r.installed.state == nil || r.installed.state.staged == nil {
		return nil, errEngineInstall
	}
	c := s.inputs.claim
	if inputs.inputs.claim != c || inputs.jobs != s.inputs {
		return nil, errEngineInstall
	}
	s.pbmAttempted = true
	layout, err := hostlayout.New(r.installed.state.staged.files.StackDirectory(), r.installed.state.staged.files.DataMount())
	if err != nil {
		return nil, errEngineInstall
	}
	service, err := hostdocker.RenderPBMService(hostdocker.PBMServiceRequest{Layout: layout, ClaimSHA256: c.Digest(), BundleSHA256: c.record.Request.BundleSHA256, OperationID: c.record.Request.OperationID, ExpiresAt: c.record.Request.ExpiresAt}, walltime.Now())
	if err != nil {
		return nil, errEngineInstall
	}
	a := &pbmServiceAuthority{job: s, inputs: inputs, service: service}
	err = a.withCurrent(ctx, func(c *Claim) error {
		cleanup := sha256.Sum256(s.authority.cleanupEvidence.data)
		staged := sha256.Sum256(inputs.record)
		record := struct {
			Schema        string `json:"schema"`
			ClaimSHA256   string `json:"claimSHA256"`
			ServiceSHA256 string `json:"serviceSHA256"`
			CleanupSHA256 string `json:"cleanupSHA256"`
			InputsSHA256  string `json:"inputsSHA256"`
		}{"HostPBMAdmissionV1", c.Digest(), service.SHA256(), hex.EncodeToString(cleanup[:]), hex.EncodeToString(staged[:])}
		var err error
		a.admission, err = pbmWrite(c, "pbm.service.admission.json", record)
		return err
	})
	if err != nil {
		return nil, err
	}
	started, err := s.gateway.StartPBM(ctx, service, a)
	if err != nil {
		return nil, err
	}
	return &StartedPBM{inputs: inputs, started: started, authority: a}, nil
}

type pbmServiceAuthority struct {
	job                                                                 *engineJob
	inputs                                                              *StagedPBMInputs
	service                                                             hostdocker.PBMService
	admission, creationEvidence, startEvidence, runningEvidence         jobEvidence
	createAttempted, startAttempted                                     bool
	createTime, startTime, providerCreatedAt                            time.Time
	daemon                                                              string
	creation                                                            *hostdocker.ServiceCreationReceipt
	started                                                             *hostdocker.ServiceStartReceipt
	running                                                             *hostdocker.ServiceRunningReceipt
	heartbeatAttempted                                                  bool
	heartbeatReportAttempted                                            bool
	backupAttempted                                                     bool
	backupEvidence                                                      jobEvidence
	storageAttempted                                                    bool
	storageSteps                                                        *pbmStorageStepState
	storageProtection, storageAdmission, storageIntent, storageEvidence jobEvidence
	heartbeatIntent, heartbeatEvidence                                  jobEvidence
	heartbeatReportIntent, heartbeatReportEvidence                      jobEvidence
}

// The owner holds job.mu through admission and the synchronous gateway call.
// This callback path intentionally performs no Docker API calls: the request
// gate may be held. The gateway separately runs full Mongo readiness checks.
func (a *pbmServiceAuthority) withCurrent(ctx context.Context, fn func(*Claim) error) error {
	_, err := a.withCurrentStage(ctx, fn)
	return err
}

// The stage identifies the refusing check, never provider text or authority.
// Context suffixes describe interruption at refusal, not its original cause.
func (a *pbmServiceAuthority) withCurrentStage(ctx context.Context, fn func(*Claim) error) (stage string, err error) {
	stage = "state"
	defer func() {
		if err != nil && ctx != nil {
			switch ctx.Err() {
			case context.DeadlineExceeded:
				stage += "-deadline"
			case context.Canceled:
				stage += "-cancelled"
			}
		}
	}()
	if a == nil || a.job == nil || a.job.owner == nil || a.job.authority == nil || a.inputs == nil {
		return stage, errEngineInstall
	}
	s := a.job
	r := s.owner
	r.mu.Lock()
	defer r.mu.Unlock()
	stage = "engine"
	if r.currentJob != s || r.revalidateLocked(ctx, false) != nil {
		return stage, errEngineInstall
	}
	previous := s.authority
	previous.mu.Lock()
	defer previous.mu.Unlock()
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	stage = "script"
	if !s.finished || s.index != 2 || len(s.jobs) != 3 || s.job.Request().ScriptID != "mdb-pbm-init" || c.active != "mdb-pbm-init" || !r.installed.state.validEngineStepLocked() || !previous.scriptVerified || previous.completed == nil || previous.completed.ExitCode != 0 || previous.cleaned == nil || !previous.cleaned.ContainerAbsent || previous.cleaned.Completion != *previous.completed || a.inputs.jobs != s.inputs {
		return stage, errEngineInstall
	}
	stage = "inputs"
	if a.inputs.verifyLocked(ctx, walltime.Now(), true) != nil {
		return stage, errEngineInstall
	}
	stage = "evidence"
	for _, e := range []jobEvidence{previous.completionEvidence, previous.cleanupEvidence} {
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return stage, errEngineInstall
		}
	}
	if len(a.admission.data) > 0 && verifyEngineRecord(c.root, a.admission.name, a.admission.data, a.admission.identity) != nil {
		return stage, errEngineInstall
	}
	stage = "callback"
	if err := fn(c); err != nil {
		return stage, err
	}
	return "", nil
}

func (a *pbmServiceAuthority) BeforePBMCreate(ctx context.Context, service hostdocker.PBMService, daemon string) error {
	if a == nil || a.createAttempted {
		return errEngineInstall
	}
	a.createAttempted = true
	if service.SHA256() != a.service.SHA256() || daemon == "" || len(a.admission.data) == 0 {
		return errEngineInstall
	}
	return a.withCurrent(ctx, func(c *Claim) error {
		a.createTime = walltime.Now()
		record := struct {
			Schema        string    `json:"schema"`
			ClaimSHA256   string    `json:"claimSHA256"`
			ServiceSHA256 string    `json:"serviceSHA256"`
			DaemonID      string    `json:"daemonId"`
			CreatedAt     time.Time `json:"createdAt"`
		}{"HostPBMCreateIntentV1", c.Digest(), service.SHA256(), daemon, a.createTime}
		if writeStageRecord(c.root, "pbm.service.create.intent.json", record) != nil {
			return errEngineInstall
		}
		a.daemon = daemon
		return nil
	})
}

func (a *pbmServiceAuthority) RecordPBMCreated(ctx context.Context, r hostdocker.ServiceCreationReceipt) error {
	if a == nil || a.creation != nil || a.daemon == "" || r.Schema != "HostPBMServiceCreationV1" || r.DaemonID != a.daemon || r.ServiceSHA256 != a.service.SHA256() || r.Name != a.service.Name() || !validImageDigest("sha256:"+r.ContainerID) || r.Warnings < -1 || !pbmObserved(r.ObservedAt, a.createTime) {
		return errEngineInstall
	}
	return a.record(ctx, func(c *Claim) error {
		var err error
		a.creationEvidence, err = pbmWrite(c, "pbm.service.create.result.json", r)
		if err == nil {
			a.creation = &r
		}
		return err
	})
}

func (a *pbmServiceAuthority) BeforePBMStart(ctx context.Context, r hostdocker.ServiceCreationReceipt, created time.Time) error {
	if a == nil || a.startAttempted {
		return errEngineInstall
	}
	a.startAttempted = true
	if a.creation == nil || r != *a.creation || r.Warnings != 0 || created.Before(a.createTime) || created.After(r.ObservedAt) {
		return errEngineInstall
	}
	return a.withCurrent(ctx, func(c *Claim) error {
		e := a.creationEvidence
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errEngineInstall
		}
		a.startTime = walltime.Now()
		record := struct {
			Schema            string                            `json:"schema"`
			ClaimSHA256       string                            `json:"claimSHA256"`
			Creation          hostdocker.ServiceCreationReceipt `json:"creation"`
			ProviderCreatedAt time.Time                         `json:"providerCreatedAt"`
			CreatedAt         time.Time                         `json:"createdAt"`
		}{"HostPBMStartIntentV1", c.Digest(), r, created, a.startTime}
		if writeStageRecord(c.root, "pbm.service.start.intent.json", record) != nil {
			return errEngineInstall
		}
		a.providerCreatedAt = created
		return nil
	})
}

func (a *pbmServiceAuthority) RecordPBMStarted(ctx context.Context, r hostdocker.ServiceStartReceipt) error {
	if a == nil || a.started != nil || a.creation == nil || r.Schema != "HostPBMServiceStartV1" || r.Creation != *a.creation || !r.ProviderAcknowledged || a.providerCreatedAt.IsZero() || r.ProviderCreatedAt != a.providerCreatedAt || !pbmObserved(r.ObservedAt, a.startTime) {
		return errEngineInstall
	}
	return a.record(ctx, func(c *Claim) error {
		var err error
		a.startEvidence, err = pbmWrite(c, "pbm.service.start.result.json", r)
		if err == nil {
			a.started = &r
		}
		return err
	})
}

func (a *pbmServiceAuthority) RecordPBMRunning(ctx context.Context, r hostdocker.ServiceRunningReceipt) error {
	if a == nil || a.running != nil || a.started == nil || r.Schema != "HostPBMServiceRunningV1" || r.Creation != a.started.Creation || r.ProviderCreatedAt != a.started.ProviderCreatedAt || r.PID <= 0 || r.ProviderStartedAt.Before(r.ProviderCreatedAt) || r.ProviderStartedAt.Before(a.startTime) || r.ProviderStartedAt.After(a.started.ObservedAt) || !pbmObserved(r.ObservedAt, a.started.ObservedAt) {
		return errEngineInstall
	}
	return a.record(ctx, func(c *Claim) error {
		var err error
		a.runningEvidence, err = pbmWrite(c, "pbm.service.running.result.json", r)
		if err == nil {
			a.running = &r
		}
		return err
	})
}

func (a *pbmServiceAuthority) record(ctx context.Context, fn func(*Claim) error) error {
	c := a.inputs.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != "mdb-pbm-init" || c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	for _, e := range []jobEvidence{a.admission, a.creationEvidence, a.startEvidence} {
		if len(e.data) > 0 && verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errEngineInstall
		}
	}
	return fn(c)
}
func (a *pbmServiceAuthority) verifyRecordsLocked() error {
	c := a.inputs.inputs.claim
	for _, e := range []jobEvidence{a.admission, a.creationEvidence, a.startEvidence, a.runningEvidence} {
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errEngineInstall
		}
	}
	for _, e := range []jobEvidence{a.heartbeatIntent, a.heartbeatEvidence, a.heartbeatReportIntent, a.heartbeatReportEvidence, a.storageProtection, a.storageAdmission, a.storageIntent, a.storageEvidence} {
		if len(e.data) > 0 && verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errEngineInstall
		}
	}
	if a.storageSteps != nil {
		for _, e := range a.storageSteps.evidence {
			if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
				return errEngineInstall
			}
		}
	}
	return nil
}
func pbmWrite(c *Claim, name string, value any) (jobEvidence, error) {
	data, identity, err := writeMongoServiceRecord(c.root, name, value)
	return jobEvidence{name, data, identity}, err
}
func pbmObserved(observed, after time.Time) bool {
	return !after.IsZero() && observed.Location() == time.UTC && !observed.Before(after) && !observed.After(walltime.Now())
}
