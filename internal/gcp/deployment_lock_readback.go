// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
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
	if ctx == nil || ctx.Err() != nil || c == nil || c.clock == nil || c.evidenceTTL <= 0 || c.commandTimeout <= 0 || j.submitted == nil || c.boundary != j.writeBoundary || !j.writeRuntime.matches(c.boundary) || len(j.records) != 3 || !j.unchanged() {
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
		request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 16 << 10, StderrLimitBytes: 1024}
		result, err := c.boundary.runSDKRecordRead(ctx, request, j.writeRuntime, sdkRecordReadTarget{Account: target.Account, Project: target.Project, Bucket: target.Bucket, Object: target.Object, Mode: "get"})
		if err != nil || result.Stderr.String() != "" || !fresh() {
			return nil, errDeploymentLockInsert
		}
		observed, exists, err := parseObjectDescriptor(result.Stdout, target.Bucket, target.Object)
		var metadata []objectWireV560
		if err != nil || !exists || observed != *j.submitted || decodeVersionJSON(result.Stdout, &metadata) != nil || len(metadata) != 1 || string(metadata[0].Metageneration) != "1" || metadata[0].Generation != strconv.FormatUint(uint64(j.submitted.Generation), 10) {
			return nil, errDeploymentLockInsert
		}
		return bytes.Clone(result.Stdout), nil
	}
	before, err := readMetadata()
	if err != nil {
		return fail()
	}
	pinned := objectURL(target.Bucket, target.Object) + "#" + strconv.FormatUint(uint64(j.submitted.Generation), 10)
	content, err := c.run(ctx, "DeploymentLockPinnedReadV1", globalArguments(common, "storage", "cat", pinned))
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
