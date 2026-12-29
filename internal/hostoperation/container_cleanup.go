// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"time"
)

func (a *creationAuthority) BeforeCleanup(ctx context.Context, receipt hostdocker.CompletionReceipt) error {
	if a == nil || ctx == nil {
		return errors.New("missing cleanup authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cleanupAttempted {
		return errors.New("job cleanup already attempted")
	}
	a.cleanupAttempted = true
	if a.completed == nil || *a.completed != receipt || !a.scriptVerified || receipt.ExitCode != 0 {
		return errors.New("successful job completion not recorded")
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	now := walltime.Now()
	if a.staged.verifyLocked(ctx, now) != nil || a.staged.bindJob(a.attempt, a.job) != nil {
		return errors.New("job cleanup ownership changed")
	}
	record := struct {
		Schema      string                       `json:"schema"`
		ClaimSHA256 string                       `json:"claimSHA256"`
		ScriptID    string                       `json:"scriptId"`
		Receipt     hostdocker.CompletionReceipt `json:"receipt"`
	}{"HostContainerCompletionReceiptV1", c.Digest(), a.attempt.script.ID(), receipt}
	data, err := json.Marshal(record)
	if err != nil || verifyEngineRecord(c.root, a.cleanupRecordName("completion.result"), data, a.completionEvidence.identity) != nil {
		return errors.New("completion evidence changed before cleanup")
	}
	intent := struct {
		Schema       string                       `json:"schema"`
		ClaimSHA256  string                       `json:"claimSHA256"`
		Completion   hostdocker.CompletionReceipt `json:"completion"`
		AuthorizedAt time.Time                    `json:"authorizedAt"`
	}{"HostContainerCleanupIntentV1", c.Digest(), receipt, now}
	if writeStageRecord(c.root, a.cleanupRecordName("cleanup.intent"), intent) != nil || c.check(ctx, walltime.Now()) != nil {
		return errors.New("cleanup intent not durable or ownership lost")
	}
	a.cleanupIntent = true
	return nil
}

func (a *creationAuthority) RecordCleaned(ctx context.Context, receipt hostdocker.CleanupReceipt) error {
	if a == nil || ctx == nil {
		return errors.New("missing cleanup receipt authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cleanupIntent || a.cleanupReceiptAttempted || a.completed == nil {
		return errors.New("cleanup not authorized or receipt already attempted")
	}
	a.cleanupReceiptAttempted = true
	if receipt.Schema != "HostContainerCleanupV1" || receipt.Completion != *a.completed || !receipt.ContainerAbsent || receipt.ObservedAt.Before(a.completed.ObservedAt) || receipt.ObservedAt.After(time.Now()) {
		return errors.New("cleanup receipt differs from original completion")
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checkOwnership(ctx) != nil || c.active != a.attempt.script.ID() {
		return errors.New("cleanup receipt ownership changed")
	}
	record := struct {
		Schema      string                    `json:"schema"`
		ClaimSHA256 string                    `json:"claimSHA256"`
		ScriptID    string                    `json:"scriptId"`
		Receipt     hostdocker.CleanupReceipt `json:"receipt"`
	}{"HostContainerCleanupReceiptV1", c.Digest(), a.attempt.script.ID(), receipt}
	if writeStageRecord(c.root, a.cleanupRecordName("cleanup.result"), record) != nil {
		return errors.New("cleanup result not durable")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	name := a.cleanupRecordName("cleanup.result")
	identity, err := c.root.Lstat(name)
	if err != nil || verifyEngineRecord(c.root, name, encoded, identity) != nil {
		return errors.New("cleanup record changed")
	}
	a.cleanupEvidence = jobEvidence{name, encoded, identity}
	a.cleaned = &receipt
	return nil
}

func (a *creationAuthority) cleanupRecordName(suffix string) string {
	return "operation-" + a.staged.claim.record.Request.OperationID + "-" + a.attempt.script.ID() + "." + suffix + ".json"
}
