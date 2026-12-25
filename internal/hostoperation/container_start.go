// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

func (a *creationAuthority) BeforeStart(ctx context.Context, r hostdocker.CreationReceipt, createdAt time.Time) error {
	if a == nil {
		return errors.New("missing container start authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.startConsumed {
		return errors.New("container start already attempted")
	}
	a.startConsumed = true
	if a.created == nil || *a.created != r || r.Warnings != 0 {
		return errors.New("container creation not durably verified")
	}
	now := walltime.Now()
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if createdAt.IsZero() || createdAt.Before(c.record.CreatedAt) || createdAt.After(now) {
		return errors.New("container provider creation time is not within the claimed operation")
	}
	if err := a.staged.verifyLocked(ctx, now); err != nil {
		return err
	}
	if err := a.staged.bindJob(a.attempt, a.job); err != nil {
		return err
	}
	bundle, err := hostinstall.Inspect(ctx, c.root, c.key)
	if err != nil || bundle.Digest() != c.bundle.Digest() {
		return errors.New("host release changed before container start")
	}
	name := "operation-" + c.record.Request.OperationID + "-" + a.attempt.script.ID() + ".container.result.json"
	if err := verifyContainerRecord(c.root, name, a.creationRecord); err != nil {
		return err
	}
	intent := struct {
		Schema            string                     `json:"schema"`
		ClaimSHA256       string                     `json:"claimSHA256"`
		Creation          hostdocker.CreationReceipt `json:"creation"`
		StartedAt         time.Time                  `json:"startedAt"`
		ProviderCreatedAt time.Time                  `json:"providerCreatedAt"`
	}{"HostContainerStartIntentV1", c.Digest(), r, now, createdAt}
	if err := c.check(ctx, now); err != nil {
		return err
	}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+"-"+a.attempt.script.ID()+".start.intent.json", intent); err != nil {
		return err
	}
	if err := c.check(ctx, now); err != nil {
		return err
	}
	a.providerCreatedAt = createdAt
	a.startAt = now
	a.startIntent = true
	return nil
}

func (a *creationAuthority) RecordStarted(ctx context.Context, r hostdocker.StartReceipt) error {
	if a == nil {
		return errors.New("missing container start authority")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.startIntent || a.startReceiptAttempted || a.created == nil {
		return errors.New("container start intent absent or receipt attempted")
	}
	a.startReceiptAttempted = true
	if r.Schema != "HostContainerStartV1" || r.DaemonID != a.created.DaemonID || r.ContainerID != a.created.ContainerID || r.JobSHA256 != a.created.JobSHA256 || r.ObservedAt.Before(a.startAt) || r.ProviderCreatedAt.IsZero() || !r.ProviderCreatedAt.Equal(a.providerCreatedAt) || !r.ProviderAcknowledged || r.ProviderQuiescenceVerified {
		return errors.New("container start receipt identity mismatch")
	}
	c := a.staged.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkOwnership(ctx); err != nil {
		return err
	}
	record := struct {
		Schema      string                  `json:"schema"`
		ClaimSHA256 string                  `json:"claimSHA256"`
		Receipt     hostdocker.StartReceipt `json:"receipt"`
	}{"HostContainerStartReceiptV1", c.Digest(), r}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+"-"+a.attempt.script.ID()+".start.result.json", record); err != nil {
		return err
	}
	a.started = &r
	return nil
}

func verifyContainerRecord(root *os.Root, name string, want []byte) error {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() != int64(len(want)) {
		return errors.New("container creation record identity changed")
	}
	file, err := root.Open(name)
	if err != nil {
		return errors.New("container creation record unavailable")
	}
	defer func() { _ = file.Close() }()
	opened, statErr := file.Stat()
	data, readErr := io.ReadAll(io.LimitReader(file, int64(len(want))+1))
	if statErr != nil || readErr != nil || !os.SameFile(info, opened) || !bytes.Equal(data, want) {
		return errors.New("container creation record changed")
	}
	return nil
}
