// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// StartAuthority is an additional capability supplied by the SAME authority
// that durably recorded creation. A fresh arbitrary receipt cannot grant it.
type StartAuthority interface {
	BeforeStart(context.Context, CreationReceipt, time.Time) error
	RecordStarted(context.Context, StartReceipt) error
}

type StartReceipt struct {
	Schema                     string    `json:"schema"`
	DaemonID                   string    `json:"daemonId"`
	ContainerID                string    `json:"containerId"`
	JobSHA256                  string    `json:"jobSHA256"`
	ObservedAt                 time.Time `json:"observedAt"`
	ProviderCreatedAt          time.Time `json:"providerCreatedAt"`
	ProviderAcknowledged       bool      `json:"providerAcknowledged"`
	ProviderQuiescenceVerified bool      `json:"providerQuiescenceVerified"`
}

type executionState struct {
	mu                  sync.Mutex
	attempted           bool
	authority           CreationAuthority
	observationGate     chan struct{}
	completionAttempted bool
	cleanupAttempted    bool
}

// StartedJob represents a recorded 204 acknowledgment, NOT script success,
// running-state verification, or permission to release the host claim.
type StartedJob struct {
	created CreatedJob
	receipt StartReceipt
}

func (j StartedJob) Receipt() StartReceipt { return j.receipt }

type StartEvidenceError struct{ receipt StartReceipt }

func (e *StartEvidenceError) Error() string {
	return "container start acknowledged but receipt not durable; preserve claim and investigate"
}
func (e *StartEvidenceError) Receipt() StartReceipt { return e.receipt }

// Start verifies the exact created container and dispatches at most once across
// copies of CreatedJob. Any failed verification/dispatch consumes this handle.
// A 304 (already started) is a conflict, never an idempotent success. External
// writers must be excluded from the backend daemon. Full IDs alone do not
// prevent Docker name fallback; the host must enforce the JobGateway namespace
// restriction and backend isolation before enabling this path.
func (j CreatedJob) Start(ctx context.Context) (StartedJob, error) {
	if ctx == nil || j.client == nil || j.execution == nil {
		return StartedJob{}, errors.New("missing created container authority")
	}
	j.execution.mu.Lock()
	defer j.execution.mu.Unlock()
	if j.execution.attempted {
		return StartedJob{}, errors.New("container start already attempted")
	}
	j.execution.attempted = true
	authority, ok := j.execution.authority.(StartAuthority)
	if !ok || !time.Now().Before(j.job.request.ExpiresAt) {
		return StartedJob{}, errors.New("missing or expired container start authority")
	}
	ctx, cancel := context.WithDeadline(ctx, j.job.request.ExpiresAt)
	defer cancel()
	data, err := j.client.get(ctx, api+"/containers/"+j.receipt.ContainerID+"/json")
	if err != nil || verifyCreated(data, j.job, j.receipt) != nil {
		return StartedJob{}, errors.New("created container configuration unverified; preserve claim and investigate")
	}
	observation, err := parseInspect(data, j.receipt.ContainerID, j.receipt.DaemonID)
	if err != nil || observation.createdAt.After(j.receipt.ObservedAt) {
		return StartedJob{}, errors.New("container creation time unverified")
	}
	_, err = j.client.exchange(ctx, http.MethodPost, api+"/containers/"+j.receipt.ContainerID+"/start", nil, http.StatusNoContent,
		func(current context.Context) error {
			return authority.BeforeStart(current, j.receipt, observation.createdAt)
		})
	if err != nil {
		return StartedJob{}, errors.New("container start outcome unverified; preserve claim and investigate")
	}
	receipt := StartReceipt{Schema: "HostContainerStartV1", DaemonID: j.receipt.DaemonID, ContainerID: j.receipt.ContainerID, JobSHA256: j.receipt.JobSHA256, ObservedAt: walltime.Now(), ProviderCreatedAt: observation.createdAt, ProviderAcknowledged: true, ProviderQuiescenceVerified: false}
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer recordCancel()
	if err := authority.RecordStarted(recordCtx, receipt); err != nil {
		return StartedJob{}, &StartEvidenceError{receipt: receipt}
	}
	return StartedJob{created: j, receipt: receipt}, nil
}
