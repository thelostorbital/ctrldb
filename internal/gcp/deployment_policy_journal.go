// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// This private journal preserves original creation evidence for one initial
// policy object. It cannot be reopened, authorize a deployment, or establish
// bucket custody. The production store must supply admission and independently
// verify the original generation before accepting a completed seed.
type deploymentPolicyWriteJournal struct {
	*deploymentWriteJournalFiles
	mu                sync.Mutex
	target            sdkDeploymentPolicyInsertTarget
	started, until    time.Time
	consumed          bool
	submitted         *control.ObjectDescriptor
	writeBoundary     *processBoundary
	writeRuntime      sdkRuntime
	readbackAttempted bool
	submittedAt       time.Time
}

func prepareDeploymentPolicyWriteJournal(directory control.StateDirectory, target sdkDeploymentPolicyInsertTarget, at, until time.Time) (*deploymentPolicyWriteJournal, error) {
	fail := func() (*deploymentPolicyWriteJournal, error) { return nil, errDeploymentPolicyInsert }
	if _, err := target.requestJSON(at); err != nil || !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.After(target.Approval.ValidUntil()) {
		return fail()
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	// Neither changed content, actor nor operation can reopen a create-only slot.
	key, err := json.Marshal(struct{ Project, Bucket, Object string }{target.Approval.Scope().Project, target.Bucket, target.Object})
	if err != nil {
		return fail()
	}
	digest := sha256.Sum256(key)
	target.Content = bytes.Clone(target.Content)
	target.Approval, err = control.ParseDeploymentApproval(target.Approval.JSON())
	if err != nil {
		return fail()
	}
	j := &deploymentPolicyWriteJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-policy-" + hex.EncodeToString(digest[:]), records: map[string]deploymentLockJournalFile{}}, target: target, started: at, until: until}
	for _, kind := range []string{"intent", "admission", "response", "submission", "readback", "verification"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	if j.write("intent", struct {
		Schema                 string
		Approval               json.RawMessage
		EstimatedRunMicros     int64
		Bucket, Object         string
		Content                []byte
		IntendedAt, ValidUntil time.Time
	}{"DeploymentPolicyWriteIntentV1", target.Approval.JSON(), target.EstimatedRunMicros, target.Bucket, target.Object, target.Content, at, until}) != nil {
		return fail()
	}
	return j, nil
}

// Capture the bounded transport response before interpreting success, including
// cancellation and expired authorization. Return those bytes even when the
// private filesystem cannot preserve them. No retry or compensation is offered.
func (j *deploymentPolicyWriteJournal) execute(ctx context.Context, transport deploymentObjectTransport, runtime sdkRuntime, clock func() time.Time) ([]byte, control.ObjectDescriptor, error) {
	fail := func(raw []byte) ([]byte, control.ObjectDescriptor, error) {
		return bytes.Clone(raw), control.ObjectDescriptor{}, errDeploymentPolicyInsert
	}
	if j == nil {
		return fail(nil)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail(nil)
	}
	j.consumed = true
	// The legacy transport checks its pinned runtime; the official client needs none.
	if ctx == nil || ctx.Err() != nil || clock == nil || transport == nil {
		return fail(nil)
	}
	dispatched := clock().UTC()
	if dispatched.Before(j.started) || !dispatched.Before(j.until) || !j.unchanged() {
		return fail(nil)
	}
	for _, kind := range []string{"response", "submission", "readback", "verification"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail(nil)
		}
	}
	beforeCall := clock().UTC()
	if ctx.Err() != nil || beforeCall.Before(dispatched) || !beforeCall.Before(j.until) {
		return fail(nil)
	}
	dispatched = beforeCall
	dispatchUntil := dispatched.Add(sdkCallTimeout)
	if j.until.Before(dispatchUntil) {
		dispatchUntil = j.until
	}
	callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(dispatched))
	raw, transportErr := transport.insertDeploymentPolicy(callCtx, runtime, j.target, dispatched)
	canceled := callCtx.Err() != nil
	cancel()
	received := clock().UTC()
	responseErr := j.write("response", struct {
		Schema                           string
		Response                         []byte
		TransportSucceeded, ContextEnded bool
		DispatchedAt, ReceivedAt         time.Time
	}{"DeploymentPolicyWriteResponseV1", bytes.Clone(raw), transportErr == nil, canceled || ctx.Err() != nil, dispatched, received})
	if responseErr != nil || transportErr != nil || canceled || ctx.Err() != nil || received.Before(dispatched) || !received.Before(dispatchUntil) {
		return fail(raw)
	}
	descriptor, err := parseDeploymentPolicySubmission(raw, j.target, dispatched, received)
	if err != nil {
		return fail(raw)
	}
	intentHash := sha256.Sum256(j.records["intent"].data)
	responseHash := sha256.Sum256(j.records["response"].data)
	admissionHash := ""
	if saved, ok := j.records["admission"]; ok {
		digest := sha256.Sum256(saved.data)
		admissionHash = hex.EncodeToString(digest[:])
	}
	if j.write("submission", struct {
		Schema, IntentSHA256, ResponseSHA256, AdmissionSHA256 string
		Descriptor                                            control.ObjectDescriptor
	}{"DeploymentPolicySubmissionV1", hex.EncodeToString(intentHash[:]), hex.EncodeToString(responseHash[:]), admissionHash, descriptor}) != nil {
		return fail(raw)
	}
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(received) || !finished.Before(dispatchUntil) || !j.unchanged() {
		return fail(raw)
	}
	j.submitted, j.submittedAt = &descriptor, finished
	j.writeBoundary, j.writeRuntime = transportBoundary(transport), runtime
	return bytes.Clone(raw), descriptor, nil
}

// verifyReadback accepts only a successful in-process journal, never imported
// submission JSON. The current live generation must equal the original upload
// before AND after the generation-pinned media read. No mutation is available.
// This proves object bytes/readback only; original bucket custody, permissions,
// complete admission and the continuous ownership actor remain separate gates.
func (j *deploymentPolicyWriteJournal) verifyReadback(ctx context.Context, c *ReadClient) (control.StoredObject, error) {
	fail := func() (control.StoredObject, error) {
		return control.StoredObject{}, errDeploymentPolicyInsert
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
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Approval.Scope().Account, project: target.Approval.Scope().Project})
	if err != nil || !fresh() {
		return fail()
	}
	readMetadata := func() ([]byte, error) {
		raw, observed, exists, err := c.readCurrentDeploymentLockMetadata(ctx, j.writeRuntime, sdkRecordReadTarget{Account: target.Approval.Scope().Account, Project: target.Approval.Scope().Project, Bucket: target.Bucket, Object: target.Object, Mode: "get"}, common.projectNumber)
		if err != nil || !fresh() || !exists || observed != *j.submitted {
			return nil, errDeploymentPolicyInsert
		}
		return raw, nil
	}
	before, err := readMetadata()
	if err != nil {
		return fail()
	}
	// Pinned to the submitted generation; official client under ADC.
	content, err := c.readDeploymentLockMedia(ctx, j.writeRuntime, googleLockMediaTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Bucket: target.Bucket, Object: target.Object, Generation: int64(j.submitted.Generation)})
	if err != nil || !fresh() || !j.submitted.MatchesContent(content) || !bytes.Equal(content, target.Content) {
		return fail()
	}
	if _, err := target.requestJSON(previous); err != nil {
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
	}{"DeploymentPolicyReadbackV1", hex.EncodeToString(submissionHash[:]), hex.EncodeToString(contentHash[:]), common.projectNumber, *j.submitted, before, after, started, until}) != nil || !fresh() {
		return fail()
	}
	return control.StoredObject{Content: bytes.Clone(content), Descriptor: *j.submitted}, nil
}
