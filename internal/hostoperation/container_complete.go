// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

func (a *creationAuthority) RecordCompleted(ctx context.Context, r hostdocker.CompletionReceipt, stdout []byte) error {
	if a == nil {
		return errors.New("missing container completion authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started == nil || a.completionAttempted {
		return errors.New("container start unrecorded or completion already attempted")
	}
	a.completionAttempted = true
	start := a.started
	if r.Schema != "HostContainerCompletionV1" || r.ContainerID != start.ContainerID || r.DaemonID != start.DaemonID || r.JobSHA256 != start.JobSHA256 || !r.ProviderCreatedAt.Equal(start.ProviderCreatedAt) || r.ProcessStartedAt.IsZero() || r.ProcessStartedAt.Before(r.ProviderCreatedAt) || r.ProcessStartedAt.After(start.ObservedAt) || r.ProcessFinishedAt.Before(r.ProcessStartedAt) || r.ObservedAt.Before(r.ProcessFinishedAt) || r.ProviderQuiescenceVerified {
		return errors.New("container completion identity or lifetime mismatch")
	}
	result, err := parseResult(stdout, a.attempt.script.ID(), r.ExitCode)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(stdout)
	if r.StdoutSHA256 != hex.EncodeToString(sum[:]) {
		return errors.New("container script result digest mismatch")
	}
	// RecordResult performs fresh claim ownership verification and canonical
	// output validation before writing. A later failure leaves the claim blocked
	// with partial durable evidence; it does not permit replay of this attempt.
	if err := a.attempt.RecordResult(ctx, stdout, r.ExitCode, walltime.Now()); err != nil {
		return err
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkOwnership(ctx); err != nil {
		return err
	}
	if c.active != a.attempt.script.ID() {
		return errors.New("host active step changed before completion recording")
	}
	record := struct {
		Schema      string                       `json:"schema"`
		ClaimSHA256 string                       `json:"claimSHA256"`
		ScriptID    string                       `json:"scriptId"`
		Receipt     hostdocker.CompletionReceipt `json:"receipt"`
	}{"HostContainerCompletionReceiptV1", c.Digest(), a.attempt.script.ID(), r}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+"-"+a.attempt.script.ID()+".completion.result.json", record); err != nil {
		return err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	name := "operation-" + c.record.Request.OperationID + "-" + a.attempt.script.ID() + ".completion.result.json"
	identity, err := c.root.Lstat(name)
	if err != nil || verifyEngineRecord(c.root, name, encoded, identity) != nil {
		return errors.New("completion record changed")
	}
	a.completionEvidence = jobEvidence{name, encoded, identity}
	a.completed = &r
	a.scriptVerified = result.OK
	return nil
}
