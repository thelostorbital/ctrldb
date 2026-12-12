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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// This is forensic storage for the private transport, never admission or lock
// ownership. The production caller must independently establish all admission
// prerequisites and verify exact-generation provider readback. No saved journal
// can be reopened to dispatch again. An incomplete file blocks the same slot.
type deploymentLockWriteJournal struct {
	*deploymentWriteJournalFiles
	mu                sync.Mutex
	target            sdkDeploymentLockInsertTarget
	started, until    time.Time
	consumed          bool
	submitted         *control.ObjectDescriptor
	submittedAt       time.Time
	writeBoundary     *processBoundary
	readbackAttempted bool
	// refusal is the fixed name of the execute check that failed.
	refusal string
}

// executeRefusal names the execute check that failed ("" if none did).
func (j *deploymentLockWriteJournal) executeRefusal() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.refusal
}

// Shared private file custody only; this type cannot dispatch provider work.
type deploymentWriteJournalFiles struct {
	directory     control.StateDirectory
	directoryInfo os.FileInfo
	prefix        string
	// recordsMu guards records for the journals more than one goroutine uses:
	// the storage gate's journal is appended by stage code while the ownership
	// actor's renewals and the custody refresh re-read it. write, unchanged and
	// record take it; saved record bytes are never modified after write.
	recordsMu sync.Mutex
	records   map[string]deploymentLockJournalFile
}

type deploymentLockJournalFile struct {
	data []byte
	info os.FileInfo
}

func prepareDeploymentLockWriteJournal(directory control.StateDirectory, target sdkDeploymentLockInsertTarget, at, until time.Time) (*deploymentLockWriteJournal, error) {
	fail := func() (*deploymentLockWriteJournal, error) { return nil, errDeploymentLockInsert }
	if !target.valid() || !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) {
		return fail()
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	// Different contents cannot manufacture a second attempt for the same
	// conditional write. Another process must win exclusive intent publication.
	key, err := json.Marshal(struct {
		Project, Bucket, Object string
		ExpectedGeneration      uint64
	}{target.Project, target.Bucket, target.Object, target.ExpectedGeneration})
	if err != nil {
		return fail()
	}
	digest := sha256.Sum256(key)
	target.Content = bytes.Clone(target.Content)
	j := &deploymentLockWriteJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-lock-" + hex.EncodeToString(digest[:]), records: map[string]deploymentLockJournalFile{}}, target: target, started: at, until: until}
	for _, kind := range []string{"intent", "admission", "response", "submission", "readback", "verification"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	err = j.write("intent", struct {
		Schema                 string
		Target                 sdkDeploymentLockInsertTarget
		IntendedAt, ValidUntil time.Time
	}{"DeploymentLockWriteIntentV1", target, at, until})
	if err != nil {
		return fail()
	}
	return j, nil
}

func (j *deploymentWriteJournalFiles) path(kind string) string {
	return filepath.Join(j.directory.Path(), j.prefix+"."+kind+".json")
}

// record returns the saved record of one kind.
func (j *deploymentWriteJournalFiles) record(kind string) (deploymentLockJournalFile, bool) {
	j.recordsMu.Lock()
	defer j.recordsMu.Unlock()
	record, ok := j.records[kind]
	return record, ok
}

// data returns the saved bytes of one kind, nil when it was never written.
func (j *deploymentWriteJournalFiles) data(kind string) []byte {
	record, _ := j.record(kind)
	return record.data
}

func (j *deploymentWriteJournalFiles) unchanged() bool {
	j.recordsMu.Lock()
	defer j.recordsMu.Unlock()
	return j.unchangedLocked()
}

// unchangedLocked is unchanged for a caller that holds recordsMu.
func (j *deploymentWriteJournalFiles) unchangedLocked() bool {
	if _, err := control.NewStateDirectory(j.directory.Path()); err != nil {
		return false
	}
	info, err := os.Lstat(j.directory.Path())
	if err != nil || !os.SameFile(info, j.directoryInfo) {
		return false
	}
	for kind, saved := range j.records {
		path := j.path(kind)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !os.SameFile(info, saved.info) || info.Size() != int64(len(saved.data)) {
			return false
		}
		file, err := os.Open(path)
		if err != nil {
			return false
		}
		opened, statErr := file.Stat()
		raw, readErr := io.ReadAll(io.LimitReader(file, int64(len(saved.data))+1))
		closeErr := file.Close()
		if statErr != nil || !os.SameFile(info, opened) || readErr != nil || closeErr != nil || !bytes.Equal(raw, saved.data) {
			return false
		}
	}
	return true
}

func (j *deploymentWriteJournalFiles) write(kind string, value any) error {
	j.recordsMu.Lock()
	defer j.recordsMu.Unlock()
	if !j.unchangedLocked() {
		return errDeploymentLockInsert
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > control.MaxEnvelopeBytes+(512<<10) {
		return errDeploymentLockInsert
	}
	// Exclusive creation and both file/directory fsync. Preserve incomplete files.
	if writeBucketCreationRecord(j.path(kind), raw) != nil {
		return errDeploymentLockInsert
	}
	info, err := os.Lstat(j.path(kind))
	if err != nil {
		return errDeploymentLockInsert
	}
	j.records[kind] = deploymentLockJournalFile{bytes.Clone(raw), info}
	if !j.unchangedLocked() {
		return errDeploymentLockInsert
	}
	return nil
}

// execute writes intent before the bounded single dispatch, then records every
// returned byte BEFORE parsing or testing time/context/transport success. On
// persistence failure, raw bytes are still returned for the caller to preserve.
// A submission result proves no readback, ownership, renewal or safe release.
func (j *deploymentLockWriteJournal) execute(ctx context.Context, transport deploymentObjectTransport, clock func() time.Time) ([]byte, control.ObjectDescriptor, error) {
	if j == nil {
		return nil, control.ObjectDescriptor{}, errDeploymentLockInsert
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	fail := func(stage string, raw []byte) ([]byte, control.ObjectDescriptor, error) {
		j.refusal = stage
		return bytes.Clone(raw), control.ObjectDescriptor{}, errDeploymentLockInsert
	}
	if j.consumed {
		return fail("already executed", nil)
	}
	j.consumed = true
	switch {
	case ctx == nil || clock == nil || transport == nil:
		return fail("inputs", nil)
	case ctx.Err() != nil:
		return fail("context ended before dispatch", nil)
	}
	dispatched := clock().UTC()
	switch {
	case dispatched.Before(j.started) || !dispatched.Before(j.until):
		return fail("write window closed before dispatch", nil)
	case !j.unchanged():
		return fail("records changed", nil)
	}
	for _, kind := range []string{"response", "submission", "readback", "verification"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail("records changed", nil)
		}
	}
	beforeCall := clock().UTC()
	if ctx.Err() != nil || beforeCall.Before(dispatched) || !beforeCall.Before(j.until) {
		return fail("write window closed before dispatch", nil)
	}
	dispatched = beforeCall
	dispatchUntil := dispatched.Add(sdkCallTimeout)
	if j.until.Before(dispatchUntil) {
		dispatchUntil = j.until
	}
	callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(dispatched))
	raw, transportErr := transport.insertDeploymentLock(callCtx, j.target)
	canceled := callCtx.Err() != nil
	cancel()
	received := clock().UTC()
	responseErr := j.write("response", struct {
		Schema                   string
		Response                 []byte
		TransportSucceeded       bool
		ContextEnded             bool
		DispatchedAt, ReceivedAt time.Time
	}{"DeploymentLockWriteResponseV1", bytes.Clone(raw), transportErr == nil, canceled || ctx.Err() != nil, dispatched, received})
	switch {
	case responseErr != nil:
		return fail("response record", raw)
	case canceled || ctx.Err() != nil:
		return fail("context ended during dispatch", raw)
	case transportErr != nil:
		return fail("provider write"+deploymentWriteFailureLabel(raw), raw)
	case received.Before(dispatched) || !received.Before(dispatchUntil):
		return fail("response after write window", raw)
	}
	descriptor, err := parseDeploymentLockSubmission(raw, j.target, dispatched, received)
	if err != nil {
		return fail("response", raw)
	}
	// Pin the original response and exact intent in the durable submission record.
	// This is deliberately not named completion/verified: readback is still due.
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
	}{"DeploymentLockSubmissionV1", hex.EncodeToString(intentHash[:]), hex.EncodeToString(responseHash[:]), admissionHash, descriptor}) != nil {
		return fail("submission record", raw)
	}
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(received) || !finished.Before(dispatchUntil) || !j.unchanged() {
		return fail("after submission", raw)
	}
	j.submitted = &descriptor
	j.submittedAt = finished
	j.writeBoundary = transportBoundary(transport)
	return bytes.Clone(raw), descriptor, nil
}

// deploymentWriteFailureLabel names a failed write's closed diagnostic
// category and HTTP status (providerWriteFailure), or "" if raw is not one.
func deploymentWriteFailureLabel(raw []byte) string {
	var v struct {
		Category   string `json:"category"`
		HTTPStatus int    `json:"httpStatus"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	switch v.Category {
	case "http":
		if v.HTTPStatus >= 100 && v.HTTPStatus <= 599 {
			return fmt.Sprintf(" (http %d)", v.HTTPStatus)
		}
		return " (http)"
	case "timeout", "connection", "credentials", "unknown":
		return " (" + v.Category + ")"
	}
	return ""
}
