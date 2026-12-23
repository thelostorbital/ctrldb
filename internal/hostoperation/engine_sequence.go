// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"os"
)

type jobEvidence struct {
	name     string
	data     []byte
	identity os.FileInfo
}

func jobAdmissionName(index int, id string) string {
	if index == 0 {
		return "engine.job.admission.json"
	}
	return "engine.job." + id + ".admission.json"
}
func renderJobSequence(first hostdocker.Job, scripts []string) ([]hostdocker.Job, error) {
	if len(scripts) == 0 || len(scripts) > 3 || first.Request().ScriptID != scripts[0] {
		return nil, errEngineInstall
	}
	jobs := make([]hostdocker.Job, 0, len(scripts))
	seen := map[string]bool{}
	for _, id := range scripts {
		if seen[id] {
			return nil, errEngineInstall
		}
		seen[id] = true
		request := first.Request()
		request.ScriptID = id
		job, err := hostdocker.RenderJob(request, walltime.Now())
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, nil
}

// Next transfers the continuously held claim to exactly the next approved
// script. It requires the original successful execution and verified removal;
// failed, unfinished, copied/replayed or reconstructed evidence grants nothing.
// The final job has no next step; it does not release the host claim.
func (j *EngineJob) Next(ctx context.Context) (*EngineJob, error) {
	if j == nil || j.state == nil || ctx == nil {
		return nil, errEngineInstall
	}
	s := j.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.finished || s.nextAttempted || s.owner == nil || s.inputs == nil || s.authority == nil || s.index < 0 || s.index+1 >= len(s.jobs) {
		return nil, errEngineInstall
	}
	s.nextAttempted = true
	r := s.owner
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.currentJob != s || r.revalidateJobReadyLocked(ctx) != nil {
		return nil, errEngineInstall
	}
	a := s.authority
	a.mu.Lock()
	c := s.inputs.claim
	c.mu.Lock()
	attempt, err := s.admitNextLocked(ctx)
	c.mu.Unlock()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	next := s.jobs[s.index+1]
	capability, err := s.inputs.AuthorizeCreation(ctx, attempt, next, walltime.Now())
	if err != nil {
		return nil, err
	}
	authority, ok := capability.(*creationAuthority)
	if !ok || r.revalidateJobReadyLocked(ctx) != nil {
		return nil, errEngineInstall
	}
	state := &engineJob{gateway: s.gateway, job: next, authority: authority, owner: r, inputs: s.inputs, jobs: s.jobs, index: s.index + 1}
	r.currentJob = state
	return &EngineJob{state: state}, nil
}

// Caller holds job, observation, authority and claim locks, in that order.
func (s *engineJob) admitNextLocked(ctx context.Context) (Attempt, error) {
	a := s.authority
	r := s.owner
	c := s.inputs.claim
	installed := r.installed.state
	if !a.scriptVerified || a.completed == nil || a.cleaned == nil || !a.cleaned.ContainerAbsent || a.cleaned.Completion != *a.completed || a.completed.ExitCode != 0 || a.staged != s.inputs || a.job.SHA256() != s.job.SHA256() || installed.jobIndex != s.index || !installed.validEngineStepLocked() || s.inputs.verifyLocked(ctx, walltime.Now()) != nil {
		return Attempt{}, errEngineInstall
	}
	for _, e := range []jobEvidence{a.completionEvidence, a.cleanupEvidence} {
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return Attempt{}, errEngineInstall
		}
	}
	if s.index+1 >= len(c.record.Request.Scripts) {
		return Attempt{}, errEngineInstall
	}
	next := s.jobs[s.index+1]
	if next.Request().ScriptID != c.record.Request.Scripts[s.index+1] {
		return Attempt{}, errEngineInstall
	}
	name := jobAdmissionName(s.index+1, next.Request().ScriptID)
	if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
		return Attempt{}, errEngineInstall
	}
	predecessor := jobEvidence{jobAdmissionName(s.index, s.job.Request().ScriptID), installed.jobAdmission, installed.jobIdentity}
	cleanupSHA := sha256.Sum256(a.cleanupEvidence.data)
	previousSHA := sha256.Sum256(predecessor.data)
	intent := struct {
		Schema                  string `json:"schema"`
		ClaimSHA256             string `json:"claimSHA256"`
		PreviousAdmissionSHA256 string `json:"previousAdmissionSHA256"`
		CleanupSHA256           string `json:"cleanupSHA256"`
		JobSHA256               string `json:"jobSHA256"`
		ScriptID                string `json:"scriptId"`
	}{"HostNextJobIntentV1", c.Digest(), hex.EncodeToString(previousSHA[:]), hex.EncodeToString(cleanupSHA[:]), next.SHA256(), next.Request().ScriptID}
	if writeStageRecord(c.root, "engine.job."+next.Request().ScriptID+".intent.json", intent) != nil {
		return Attempt{}, errEngineInstall
	}
	attempt, err := c.startOrderedStepLocked(ctx, next.Request().ScriptID, walltime.Now(), s.job.Request().ScriptID, s.index+1)
	if err != nil {
		return Attempt{}, err
	}
	record := struct {
		Schema        string `json:"schema"`
		ClaimSHA256   string `json:"claimSHA256"`
		JobSHA256     string `json:"jobSHA256"`
		ScriptID      string `json:"scriptId"`
		AttemptRecord string `json:"attemptRecord"`
	}{"HostEngineJobAdmissionV1", c.Digest(), next.SHA256(), attempt.script.ID(), attempt.RecordName()}
	if writeStageRecord(c.root, name, record) != nil {
		return Attempt{}, errEngineInstall
	}
	data, err := json.Marshal(record)
	if err != nil {
		return Attempt{}, err
	}
	identity, err := c.root.Lstat(name)
	if err != nil || verifyEngineRecord(c.root, name, data, identity) != nil {
		return Attempt{}, errEngineInstall
	}
	installed.jobHistory = append(installed.jobHistory, predecessor, a.completionEvidence, a.cleanupEvidence)
	installed.jobIndex = s.index + 1
	installed.jobStep = attempt.script.ID()
	installed.jobAdmission = data
	installed.jobIdentity = identity
	return attempt, nil
}
