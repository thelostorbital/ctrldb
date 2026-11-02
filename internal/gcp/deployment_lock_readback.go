// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// verifyReadback accepts only a successful in-process journal, never imported
// submission JSON. The current live generation must equal the original upload
// before AND after the generation-pinned media read. No mutation is available.
// This proves object bytes/readback only; original bucket custody, permissions,
// complete admission and the continuous ownership actor remain separate gates.
func (j *deploymentLockWriteJournal) verifyReadback(ctx context.Context, c *ReadClient) (control.BootstrapLockHandleV2, error) {
	fail := func() (control.BootstrapLockHandleV2, error) {
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.readbackAttempted {
		return fail()
	}
	j.readbackAttempted = true
	if ctx == nil || ctx.Err() != nil || c == nil || c.clock == nil || c.evidenceTTL <= 0 || c.commandTimeout <= 0 || j.submitted == nil || c.boundary != j.writeBoundary || !j.writeRuntime.matches(c.boundary) || (len(j.records) != 3 && (len(j.records) != 4 || len(j.records["admission"].data) == 0)) || !j.unchanged() {
		return fail()
	}
	started := c.clock().UTC()
	until := started.Add(c.evidenceTTL)
	if j.until.Before(until) {
		until = j.until
	}
	if started.Before(j.submittedAt) || !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && j.unchanged()
		previous = at
		return ok
	}
	target := j.target
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project})
	if err != nil || !fresh() {
		return fail()
	}
	readMetadata := func() ([]byte, error) {
		raw, observed, exists, err := c.readCurrentDeploymentLockMetadata(ctx, j.writeRuntime, sdkRecordReadTarget{Account: target.Account, Project: target.Project, Bucket: target.Bucket, Object: target.Object, Mode: "get"}, common.projectNumber)
		if err != nil || !fresh() || !exists || observed != *j.submitted {
			return nil, errDeploymentLockInsert
		}
		return raw, nil
	}
	before, err := readMetadata()
	if err != nil {
		return fail()
	}
	content, err := c.readDeploymentLockMedia(ctx, j.writeRuntime, googleLockMediaTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Bucket: target.Bucket, Object: target.Object, Generation: int64(j.submitted.Generation)})
	if err != nil || !fresh() || !j.submitted.MatchesContent(content) || !bytes.Equal(content, target.Content) {
		return fail()
	}
	record, err := control.ParseLockRecordV2(content)
	if err != nil {
		return fail()
	}
	after, err := readMetadata()
	if err != nil {
		return fail()
	}
	identity, _, err := c.readIdentity(ctx, common)
	if err != nil || identity != common || !fresh() {
		return fail()
	}
	submissionHash := sha256.Sum256(j.records["submission"].data)
	contentHash := sha256.Sum256(content)
	if j.write("readback", struct {
		Schema, SubmissionSHA256, ContentSHA256, ProjectNumber string
		Descriptor                                             control.ObjectDescriptor
		Before, After                                          json.RawMessage
		ObservedAt, ValidUntil                                 time.Time
	}{"DeploymentLockReadbackV1", hex.EncodeToString(submissionHash[:]), hex.EncodeToString(contentHash[:]), common.projectNumber, *j.submitted, before, after, started, until}) != nil || !fresh() {
		return fail()
	}
	return control.BootstrapLockHandleV2{Record: record, Bytes: bytes.Clone(content), SHA256: record.RecordSHA256, Descriptor: control.ProviderDescriptor(*j.submitted)}, nil
}
