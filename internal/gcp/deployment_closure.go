// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errDeploymentClosure = errors.New("deployment closure refused or incomplete; the environment lock stays held; preserve records and investigate")

// DeploymentCompletion is the terminal record of one released deployment. It
// lists only identities and digests; it never contains credentials.
type DeploymentCompletion struct {
	Schema         string                             `json:"schema"`
	OperationID    string                             `json:"operationId"`
	Released       control.ProviderObjectDescriptorV1 `json:"released"`
	ReleasedSHA256 string                             `json:"releasedSHA256"`
	Dependencies   json.RawMessage                    `json:"dependencies"`
	SessionSHA256  string                             `json:"sessionSHA256"`
	CompletedAt    time.Time                          `json:"completedAt"`
}

// completeDeployment is the only release path for an activated deployment. It
// rechecks every original journal, freshly observes the original VM and its
// dependencies, records intent, releases the continuous lock exactly once and
// records the released lock. Release is never retried; any failure leaves an
// ambiguous release visible for the documented closure procedure.
func (r *approvedDeploymentPrerequisites) completeDeployment(ctx context.Context) (completion DeploymentCompletion, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.HostEnrollment) == 0 || len(r.HostMetrics.JSON()) == 0 {
		return completion, errDeploymentClosure
	}
	p := r.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	s, e := p.hostSession, p.hostEnrollment
	if p.failed || p.closing || p.phase != "application-firewall-verified" || s == nil || e == nil || s.failed || !s.priorUnchanged() || s.access.journal == nil || !s.access.journal.unchanged() || len(s.access.journal.records["outcome"].data) == 0 {
		return completion, errDeploymentClosure
	}
	p.closing = true
	defer func() {
		if err != nil {
			p.failed = true
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	g := p.owner.storage.gate
	if !g.journal.unchanged() {
		return completion, errDeploymentClosure
	}
	// Stages trusted what this run created and read back (owner decision
	// 2026-10-13); this final inventory observes the original VM and every
	// dependency again, none of it reused.
	p.stage = "closure final inventory of the original VM and its dependencies"
	p.forgetChecks()
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !s.priorUnchanged() || !s.access.journal.unchanged() {
		return completion, errDeploymentClosure
	}
	operation := g.approval.Scope().OperationID
	session := backupHash(s.access.journal.records["outcome"].data)
	p.stage = "closure intent"
	if g.journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, SessionSHA256 string
		Dependencies                       json.RawMessage
		RecordedAt                         time.Time
	}{"DeploymentTerminalIntentV1", operation, session, dependencies, g.read.clock().UTC()}) != nil {
		return completion, errDeploymentClosure
	}
	p.stage = "closure single lock release"
	released, releaseErr := p.owner.manager.Release(ctx)
	completion = DeploymentCompletion{Schema: "DeploymentCompletionV1", OperationID: operation, Released: released.Descriptor, ReleasedSHA256: released.SHA256, Dependencies: dependencies, SessionSHA256: session, CompletedAt: g.read.clock().UTC()}
	if releaseErr != nil || released.SHA256 == "" {
		_ = g.journal.write("deployment-terminal-uncertain", struct {
			Schema, OperationID string
			RecordedAt          time.Time
		}{"DeploymentTerminalUncertainV1", operation, g.read.clock().UTC()})
		return completion, errDeploymentClosure
	}
	p.stage = "closure durable result"
	if g.journal.write("deployment-terminal-result", completion) != nil {
		return completion, errDeploymentClosure
	}
	p.phase = "released"
	return completion, nil
}
