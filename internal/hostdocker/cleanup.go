// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// CleanupAuthority belongs to the same durable operation that created, started
// and collected the job. It records fresh authorization before deletion and
// independent absence afterward. It must not call the gateway from callbacks.
type CleanupAuthority interface {
	BeforeCleanup(context.Context, CompletionReceipt) error
	RecordCleaned(context.Context, CleanupReceipt) error
}

type CleanupReceipt struct {
	Schema          string            `json:"schema"`
	Completion      CompletionReceipt `json:"completion"`
	ObservedAt      time.Time         `json:"observedAt"`
	ContainerAbsent bool              `json:"containerAbsent"`
}

type CleanupEvidenceError struct{ receipt CleanupReceipt }

func (e *CleanupEvidenceError) Error() string {
	return "job container absent but cleanup evidence not durable; preserve claim"
}
func (e *CleanupEvidenceError) Receipt() CleanupReceipt { return e.receipt }

// CleanupCompleted removes only this gateway's original, successfully completed
// container. No HTTP DELETE route is exposed. The gateway gate and live host
// guard exclude writers and ID-shaped names throughout identity verification,
// deletion and independent absence checks. No force, volume deletion or retries
// are allowed. This receipt does not release the environment or host claim.
func (g *JobGateway) CleanupCompleted(ctx context.Context, job CompletedJob) (CleanupReceipt, error) {
	if ctx == nil || g == nil || g.state == nil || g.state.backend == nil || g.state.beforeForward == nil {
		return CleanupReceipt{}, errEngine
	}
	created := job.started.created
	if created.execution == nil || created.client == nil || created.client.gateway == nil || created.client.gateway.state != g.state {
		return CleanupReceipt{}, errEngine
	}
	state := created.execution
	state.mu.Lock()
	if state.cleanupAttempted {
		state.mu.Unlock()
		return CleanupReceipt{}, errEngine
	}
	state.cleanupAttempted = true
	state.mu.Unlock()
	authority, ok := state.authority.(CleanupAuthority)
	if !ok || job.receipt.Schema != "HostContainerCompletionV1" || job.receipt.ExitCode != 0 || job.receipt.ContainerID != created.receipt.ContainerID || job.receipt.JobSHA256 != created.job.digest || job.receipt.DaemonID != g.state.backend.daemonID || !time.Now().Before(created.job.request.ExpiresAt) {
		return CleanupReceipt{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, created.job.request.ExpiresAt)
	defer cancel()
	select {
	case g.state.gate <- struct{}{}:
		defer func() { <-g.state.gate }()
	case <-ctx.Done():
		return CleanupReceipt{}, errEngine
	}
	approved := g.state.ids[job.receipt.ContainerID]
	if g.state.failed || approved == nil || approved.removed || !approved.startTried || approved.job.digest != created.job.digest || !g.checkForward(ctx) {
		return CleanupReceipt{}, errEngine
	}
	if g.verifyCleanupNamespace(ctx, "") != nil || g.verifyCompletedContainer(ctx, job) != nil {
		return CleanupReceipt{}, errEngine
	}
	// The same exclusive gate remains held across the final guard, durable intent
	// and deletion. A failed/ambiguous request fences this gateway permanently.
	if !g.checkForward(ctx) {
		return CleanupReceipt{}, errEngine
	}
	_, err := g.state.backend.exchange(ctx, http.MethodDelete, api+"/containers/"+job.receipt.ContainerID+"?force=false&v=false", nil, http.StatusNoContent, func(current context.Context) error { return authority.BeforeCleanup(current, job.receipt) })
	if err != nil {
		g.state.failed = true
		return CleanupReceipt{}, errEngine
	}
	if !g.checkForward(ctx) || g.verifyCleanupNamespace(ctx, job.receipt.ContainerID) != nil {
		g.state.failed = true
		return CleanupReceipt{}, errEngine
	}
	_, err = g.state.backend.get(ctx, api+"/containers/"+job.receipt.ContainerID+"/json")
	if !errors.Is(err, ErrAbsent) {
		g.state.failed = true
		return CleanupReceipt{}, errEngine
	}
	approved.removed = true
	receipt := CleanupReceipt{"HostContainerCleanupV1", job.receipt, walltime.Now(), true}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer stop()
	if authority.RecordCleaned(recordCtx, receipt) != nil {
		g.state.failed = true
		return CleanupReceipt{}, &CleanupEvidenceError{receipt}
	}
	return receipt, nil
}

func (g *JobGateway) verifyCompletedContainer(ctx context.Context, job CompletedJob) error {
	r := job.receipt
	created := job.started.created
	data, err := g.state.backend.get(ctx, api+"/containers/"+r.ContainerID+"/json")
	if err != nil || verifyContainerRecipe(data, created.job.body, created.job.name, "/usr/bin/mongosh", created.receipt, "exited") != nil {
		return errEngine
	}
	observed, err := parseInspect(data, r.ContainerID, r.DaemonID)
	if err != nil || !observed.createdAt.Equal(r.ProviderCreatedAt) || !observed.startedAt.Equal(r.ProcessStartedAt) || !observed.finishedAt.Equal(r.ProcessFinishedAt) || observed.exitCode != r.ExitCode {
		return errEngine
	}
	return nil
}

// Full inventory both rejects ID-shaped names (Docker's ID-to-name fallback)
// and proves all original baseline/other job IDs still exist. A missing target
// before dispatch is ambiguity, never permission for a name fallback deletion.
func (g *JobGateway) verifyCleanupNamespace(ctx context.Context, removed string) error {
	data, err := g.state.backend.get(ctx, api+"/containers/json?all=true")
	actual := map[string]bool{}
	if err != nil || verifyNamespace(data, map[string]*gatewayJob{}, actual) != nil {
		return errEngine
	}
	expected := len(g.state.baseline)
	for id := range g.state.baseline {
		if !actual[id] {
			return errEngine
		}
	}
	for id, job := range g.state.ids {
		if job.removed || id == removed {
			if actual[id] {
				return errEngine
			}
			continue
		}
		expected++
		if !actual[id] {
			return errEngine
		}
	}
	if len(actual) != expected {
		return errEngine
	}
	return nil
}
