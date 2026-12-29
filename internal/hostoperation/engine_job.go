// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// EngineJob owns one approved initialization attempt. Copies share consumption
// state. A successful script does not release the claim or authorize another
// step: container cessation, cleanup and database verification remain necessary.
type EngineJob struct{ state *engineJob }
type engineJob struct {
	mu                      sync.Mutex
	consumed                bool
	finished, nextAttempted bool
	pbmAttempted            bool
	owner                   *EngineObservation
	inputs                  *StagedInputs
	jobs                    []hostdocker.Job
	index                   int
	gateway                 *hostdocker.JobGateway
	job                     hostdocker.Job
	authority               *creationAuthority
}

// PrepareFirstJob binds the immutable approved sequence to the original engine
// connection, issuing authority only for its first script. It atomically transfers the engine-start fence to that
// script and publishes durable admission before returning execution capability.
// The inputs must be the completed job staging, created before service startup.
// The same engine must retain live MongoDB readiness; every gateway forward
// rechecks the original service, staged TLS identity and durable readiness.
func (r *EngineObservation) PrepareFirstJob(ctx context.Context, inputs *StagedInputs) (*EngineJob, error) {
	if r == nil || ctx == nil || inputs == nil || !inputs.jobInputs {
		return nil, errEngineInstall
	}
	r.mu.Lock()
	if r.admissionAttempted || len(r.record) == 0 || len(r.imageResult) == 0 || r.revalidateJobReadyLocked(ctx) != nil {
		r.mu.Unlock()
		return nil, errEngineInstall
	}
	c := r.installed.state.staged.inputs.claim
	c.mu.Lock()
	job, err := r.renderFirstJobLocked(ctx, inputs)
	var jobs []hostdocker.Job
	if err == nil {
		jobs, err = renderJobSequence(job, c.record.Request.Scripts)
	}
	c.mu.Unlock()
	if err != nil {
		r.mu.Unlock()
		return nil, err
	}
	r.admissionAttempted = true
	r.mu.Unlock()
	// The guard takes r.mu itself. No observation lock may be held while binding
	// or forwarding through the gateway; all other paths use r.mu then c.mu.
	gateway, err := r.client.BindJobsGuarded(ctx, jobs, r.revalidateForJobs)
	if err != nil {
		return nil, errEngineInstall
	}
	good := false
	defer func() {
		if !good {
			gateway.Close()
		}
	}()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revalidateJobReadyLocked(ctx) != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	attempt, err := r.admitFirstJobLocked(ctx, inputs, job)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	capability, err := inputs.AuthorizeCreation(ctx, attempt, job, walltime.Now())
	if err != nil {
		return nil, errEngineInstall
	}
	authority, ok := capability.(*creationAuthority)
	if !ok || r.revalidateJobReadyLocked(ctx) != nil {
		return nil, errEngineInstall
	}
	good = true
	state := &engineJob{gateway: gateway, job: job, authority: authority, owner: r, inputs: inputs, jobs: jobs}
	r.currentJob = state
	return &EngineJob{state: state}, nil
}

// Caller holds observation and claim locks. Rendering never accepts caller
// paths or identities; every field comes from this original approved claim.
func (r *EngineObservation) renderFirstJobLocked(ctx context.Context, inputs *StagedInputs) (hostdocker.Job, error) {
	s := r.installed.state
	c := s.staged.inputs.claim
	if r.verifyReadyAdmissionLocked(ctx, c) != nil || inputs.claim != c || !inputs.jobInputs || c.active != engineStartStep || s.jobStep != "" || inputs.verifyLocked(ctx, walltime.Now()) != nil {
		return hostdocker.Job{}, errEngineInstall
	}
	layout, err := hostlayout.New(s.staged.files.StackDirectory(), s.staged.files.DataMount())
	if err != nil || c.root.Name() != layout.StackDirectory() || len(c.record.Request.Scripts) == 0 {
		return hostdocker.Job{}, errEngineInstall
	}
	approved := c.record.Request
	return hostdocker.RenderJob(hostdocker.JobRequest{Layout: layout, ScriptID: approved.Scripts[0], BundleSHA256: approved.BundleSHA256, ClaimSHA256: c.Digest(), OperationID: approved.OperationID, ReplicaSet: approved.ReplicaSet, MemberDNS: approved.MemberDNS, ExpiresAt: approved.ExpiresAt}, walltime.Now())
}

func (r *EngineObservation) admitFirstJobLocked(ctx context.Context, inputs *StagedInputs, job hostdocker.Job) (Attempt, error) {
	s := r.installed.state
	c := s.staged.inputs.claim
	current, err := r.renderFirstJobLocked(ctx, inputs)
	if err != nil || current.SHA256() != job.SHA256() || s.verifyAdmissionPrerequisites(ctx, r) != nil {
		return Attempt{}, errEngineInstall
	}
	for _, name := range []string{"engine.job.intent.json", "engine.job.admission.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return Attempt{}, errEngineInstall
		}
	}
	observationSHA := sha256.Sum256(r.record)
	imagesSHA := sha256.Sum256(r.imageResult)
	readinessSHA := sha256.Sum256(r.mongoReady.record)
	intent := struct {
		Schema            string `json:"schema"`
		ClaimSHA256       string `json:"claimSHA256"`
		EngineSHA256      string `json:"engineSHA256"`
		ObservationSHA256 string `json:"observationSHA256"`
		ImagesSHA256      string `json:"imagesSHA256"`
		ReadinessSHA256   string `json:"readinessSHA256"`
		JobSHA256         string `json:"jobSHA256"`
		ScriptID          string `json:"scriptId"`
	}{"HostEngineJobIntentV1", c.Digest(), s.staged.files.SHA256(), hex.EncodeToString(observationSHA[:]), hex.EncodeToString(imagesSHA[:]), hex.EncodeToString(readinessSHA[:]), job.SHA256(), job.Request().ScriptID}
	if writeStageRecord(c.root, "engine.job.intent.json", intent) != nil {
		return Attempt{}, errEngineInstall
	}
	attempt, err := c.startStepLocked(ctx, job.Request().ScriptID, walltime.Now(), engineStartStep)
	if err != nil {
		return Attempt{}, err
	}
	result := struct {
		Schema        string `json:"schema"`
		ClaimSHA256   string `json:"claimSHA256"`
		JobSHA256     string `json:"jobSHA256"`
		ScriptID      string `json:"scriptId"`
		AttemptRecord string `json:"attemptRecord"`
	}{"HostEngineJobAdmissionV1", c.Digest(), job.SHA256(), attempt.script.ID(), attempt.RecordName()}
	if writeStageRecord(c.root, "engine.job.admission.json", result) != nil {
		return Attempt{}, errEngineInstall
	}
	data, err := json.Marshal(result)
	if err != nil {
		return Attempt{}, errEngineInstall
	}
	identity, err := c.root.Lstat("engine.job.admission.json")
	if err != nil || verifyEngineRecord(c.root, "engine.job.admission.json", data, identity) != nil {
		return Attempt{}, errEngineInstall
	}
	s.jobStep, s.jobAdmission, s.jobIdentity = attempt.script.ID(), data, identity
	return attempt, nil
}
func (s *engineInstallation) verifyAdmissionPrerequisites(ctx context.Context, r *EngineObservation) error {
	c := s.staged.inputs.claim
	if r.installed.state != s || s.jobStep != "" || r.installed.verifyStartedLocked(ctx, r.running) != nil || verifyEngineRecord(c.root, "engine.observe.result.json", r.record, r.identity) != nil || verifyEngineRecord(c.root, "engine.images.result.json", r.imageResult, r.imageIdentity) != nil {
		return errEngineInstall
	}
	return nil
}

// Caller holds the claim lock. A script fence is valid only with the original
// durable admission; changing active to an arbitrary script never broadens it.
func (s *engineInstallation) validEngineStepLocked() bool {
	c := s.staged.inputs.claim
	if s.jobStep == "" {
		return c.active == engineStartStep
	}
	if len(s.jobHistory) != 3*s.jobIndex || s.jobIndex < 0 || s.jobIndex >= len(c.record.Request.Scripts) || c.active != s.jobStep || s.jobStep != c.record.Request.Scripts[s.jobIndex] {
		return false
	}
	for _, evidence := range s.jobHistory {
		if verifyEngineRecord(c.root, evidence.name, evidence.data, evidence.identity) != nil {
			return false
		}
	}
	return verifyEngineRecord(c.root, jobAdmissionName(s.jobIndex, s.jobStep), s.jobAdmission, s.jobIdentity) == nil
}

// Run creates, starts, collects and removes a verified successful job exactly
// once through the guarded gateway. Interruption preserves the durable claim.
// Cleanup does not clear the fence or advance to another script.
func (j *EngineJob) Run(ctx context.Context, maximum time.Duration) (hostdocker.CompletedJob, error) {
	if j == nil || j.state == nil || ctx == nil || maximum <= 0 || maximum > 5*time.Minute {
		return hostdocker.CompletedJob{}, errEngineInstall
	}
	ctx, cancel := context.WithTimeout(ctx, maximum)
	defer cancel()
	s := j.state
	s.mu.Lock()
	if s.consumed || s.gateway == nil || s.authority == nil {
		s.mu.Unlock()
		return hostdocker.CompletedJob{}, errEngineInstall
	}
	s.consumed = true
	s.mu.Unlock()
	created, err := s.gateway.CreateJob(ctx, s.job, s.authority)
	if err != nil {
		return hostdocker.CompletedJob{}, err
	}
	started, err := created.Start(ctx)
	if err != nil {
		return hostdocker.CompletedJob{}, err
	}
	completed, err := started.Collect(ctx, maximum)
	if err != nil {
		return hostdocker.CompletedJob{}, err
	}
	s.authority.mu.Lock()
	verified := s.authority.scriptVerified
	s.authority.mu.Unlock()
	if !verified {
		return hostdocker.CompletedJob{}, errEngineInstall
	}
	if _, err := s.gateway.CleanupCompleted(ctx, completed); err != nil {
		return hostdocker.CompletedJob{}, err
	}
	s.mu.Lock()
	s.finished = true
	s.mu.Unlock()
	return completed, nil
}
