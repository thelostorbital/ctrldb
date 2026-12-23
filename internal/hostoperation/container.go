// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// creationAuthority is deliberately private: only a fresh, staged, claimed
// step can acquire this authority. It is single-use even when dispatch fails.
type creationAuthority struct {
	completionEvidence, cleanupEvidence                      jobEvidence
	mu                                                       sync.Mutex
	staged                                                   *StagedInputs
	attempt                                                  Attempt
	job                                                      hostdocker.Job
	consumed, intentRecorded, receiptAttempted               bool
	daemon                                                   string
	startedAt                                                time.Time
	created                                                  *hostdocker.CreationReceipt
	creationRecord                                           []byte
	startConsumed, startIntent, startReceiptAttempted        bool
	startAt                                                  time.Time
	providerCreatedAt                                        time.Time
	started                                                  *hostdocker.StartReceipt
	completionAttempted                                      bool
	completed                                                *hostdocker.CompletionReceipt
	scriptVerified                                           bool
	cleanupAttempted, cleanupIntent, cleanupReceiptAttempted bool
	cleaned                                                  *hostdocker.CleanupReceipt
}

// AuthorizeCreation binds a fixed job to a staged step and the approved claim.
// It does not contact Docker. The root path must be the exact canonical stack
// path; a staging root from another host location cannot authorize its mounts.
func (s *StagedInputs) AuthorizeCreation(ctx context.Context, a Attempt, j hostdocker.Job, now time.Time) (hostdocker.CreationAuthority, error) {
	if s == nil || s.claim == nil || !s.jobInputs {
		return nil, errors.New("missing staged host inputs")
	}
	c := s.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := s.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	if err := s.bindJob(a, j); err != nil {
		return nil, err
	}
	if a.consumed == nil || *a.consumed {
		return nil, errors.New("host step already consumed")
	}
	return &creationAuthority{staged: s, attempt: a, job: j}, nil
}

// Caller holds the claim mutex.
func (s *StagedInputs) bindJob(a Attempt, j hostdocker.Job) error {
	c := s.claim
	r := j.Request()
	approved := c.record.Request
	if j.SHA256() == "" || a.owner != c || a.claimDigest != c.Digest() || a.script.ID() != r.ScriptID || c.active != r.ScriptID || r.ClaimSHA256 != c.Digest() || r.BundleSHA256 != approved.BundleSHA256 || r.OperationID != approved.OperationID || r.ReplicaSet != approved.ReplicaSet || r.MemberDNS != approved.MemberDNS || !r.ExpiresAt.Equal(approved.ExpiresAt) || c.root.Name() != r.Layout.StackDirectory() {
		return errors.New("container job differs from claimed host inputs")
	}
	rootInfo, rootErr := c.root.Stat(".")
	pathInfo, pathErr := os.Lstat(r.Layout.StackDirectory())
	if rootErr != nil || pathErr != nil || !pathInfo.IsDir() || pathInfo.Mode().Perm() != 0700 || !os.SameFile(rootInfo, pathInfo) {
		return errors.New("container stack path no longer identifies the claimed root")
	}
	return nil
}

func (a *creationAuthority) BeforeCreate(ctx context.Context, j hostdocker.Job, daemon string) error {
	if a == nil {
		return errors.New("missing container creation authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.consumed {
		return errors.New("container creation already attempted")
	}
	a.consumed = true
	now := walltime.Now()
	// Consuming the durable step before input revalidation ensures a failed
	// revalidation cannot be retried with an older approval/attempt handle.
	if _, err := a.attempt.BeginDispatch(ctx, now); err != nil {
		return err
	}
	if j.SHA256() != a.job.SHA256() || daemon == "" {
		return errors.New("container request identity changed")
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := a.staged.verifyLocked(ctx, now); err != nil {
		return err
	}
	if err := a.staged.bindJob(a.attempt, j); err != nil {
		return err
	}
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		ScriptID    string    `json:"scriptId"`
		JobSHA256   string    `json:"jobSHA256"`
		DaemonID    string    `json:"daemonId"`
		Name        string    `json:"name"`
		StartedAt   time.Time `json:"startedAt"`
	}{"HostContainerIntentV1", c.Digest(), a.attempt.script.ID(), j.SHA256(), daemon, j.Name(), now}
	name := "operation-" + c.record.Request.OperationID + "-" + a.attempt.script.ID() + ".container.intent.json"
	if err := writeStageRecord(c.root, name, intent); err != nil {
		return err
	}
	if err := c.check(ctx, now); err != nil {
		return err
	}
	a.daemon = daemon
	a.startedAt = now
	a.intentRecorded = true
	return nil
}

func (a *creationAuthority) RecordCreated(ctx context.Context, r hostdocker.CreationReceipt) error {
	if a == nil {
		return errors.New("missing container creation authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.intentRecorded || a.receiptAttempted {
		return errors.New("container intent absent or receipt already attempted")
	}
	a.receiptAttempted = true
	if r.Schema != "HostContainerCreationV1" || r.DaemonID != a.daemon || !hashPattern.MatchString(r.ContainerID) || r.JobSHA256 != a.job.SHA256() || r.Name != a.job.Name() || r.ObservedAt.Before(a.startedAt) || r.Warnings < -1 {
		return errors.New("container creation receipt identity mismatch")
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	// Record authoritative observations after expiry, without authorizing start.
	if err := c.checkOwnership(ctx); err != nil {
		return err
	}
	record := struct {
		Schema      string                     `json:"schema"`
		ClaimSHA256 string                     `json:"claimSHA256"`
		ScriptID    string                     `json:"scriptId"`
		Receipt     hostdocker.CreationReceipt `json:"receipt"`
	}{"HostContainerReceiptV1", c.Digest(), a.attempt.script.ID(), r}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+"-"+a.attempt.script.ID()+".container.result.json", record); err != nil {
		return err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return errors.New("container creation receipt encoding failed")
	}
	a.created = &r
	a.creationRecord = encoded
	return nil
}
