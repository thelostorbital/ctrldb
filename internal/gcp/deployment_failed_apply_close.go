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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errFailedApplyClose = errors.New("failed apply close stopped; the lock and every record are preserved; investigate before any new operation")

// failedApplyCloseStep names, in fixed text, the check that refused a review
// or close of a failed apply. It is errFailedApplyClose for every caller.
type failedApplyCloseStep string

func (s failedApplyCloseStep) Error() string        { return errFailedApplyClose.Error() + ": " + string(s) }
func (s failedApplyCloseStep) Is(target error) bool { return target == errFailedApplyClose }

// FailedApplyClosure is the terminal record of a failed disposable apply that
// was closed: its held lock was released by a reviewed close, and the apply
// created exactly the listed resources plus possibly the uncertain steps. It
// is distinct from DeploymentCompletionV1 and admits only teardown.
type FailedApplyClosure struct {
	Schema           string                             `json:"schema"`
	OperationID      string                             `json:"operationId"`
	CloseOperationID string                             `json:"closeOperationId"`
	ReleasedSHA256   string                             `json:"releasedSha256"`
	Released         control.ProviderObjectDescriptorV1 `json:"released"`
	Resources        []provision.TeardownResource       `json:"resources"`
	Uncertain        []string                           `json:"uncertain"`
	ClosedAt         time.Time                          `json:"closedAt"`
}

func failedApplyClosureName(apply string) string {
	return "deployment-storage-admission-" + apply + ".deployment-terminal-closed.json"
}

// readFailedApplyClosure reads the closure record of one apply.
func readFailedApplyClosure(directory control.StateDirectory, apply string) (FailedApplyClosure, error) {
	raw, err := directory.ReadRecord(failedApplyClosureName(apply), control.MaxEnvelopeBytes)
	var closure FailedApplyClosure
	if err != nil || decodeVersionJSON(raw, &closure) != nil || closure.Schema != "DeploymentClosedAfterFailureV1" || closure.OperationID != apply || closure.CloseOperationID == "" || closure.ReleasedSHA256 == "" || closure.Released.Generation == 0 || closure.Resources == nil || closure.Uncertain == nil {
		return FailedApplyClosure{}, fmt.Errorf("%w: terminal result or closure record", errTeardownInventory)
	}
	return closure, nil
}

// failedApplyLock is the newest lock record the failed apply verified writing
// or had accepted by the provider, from its own lock-write journals (never
// inferred from a provider read).
func failedApplyLastLock(directory control.StateDirectory, apply string) (control.LockRecordV2, provision.FailedApplyLock, error) {
	fail := func(stage string) (control.LockRecordV2, provision.FailedApplyLock, error) {
		return control.LockRecordV2{}, provision.FailedApplyLock{}, failedApplyCloseStep("lock records > " + stage)
	}
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		return fail("state directory")
	}
	var newest control.LockRecordV2
	var lock provision.FailedApplyLock
	for _, entry := range entries {
		prefix, ok := strings.CutSuffix(entry.Name(), ".intent.json")
		if !ok || !strings.HasPrefix(prefix, "deployment-lock-") {
			continue
		}
		raw, err := directory.ReadRecord(entry.Name(), control.MaxEnvelopeBytes)
		// The exact shapes the lock store writes (deployment_lock_journal.go,
		// deployment_lock_store.go); decoding is strict.
		var intent struct {
			Schema                 string
			Target                 sdkDeploymentLockInsertTarget
			IntendedAt, ValidUntil time.Time
		}
		if err != nil || decodeVersionJSON(raw, &intent) != nil || intent.Schema != "DeploymentLockWriteIntentV1" || !intent.Target.valid() {
			return fail("malformed lock write intent")
		}
		record, err := control.ParseLockRecordV2(intent.Target.Content)
		if err != nil {
			return fail("malformed lock write intent")
		}
		if record.OperationID != apply || record.State != control.LockStateHeld {
			continue
		}
		// A write the apply verified, or one the provider accepted (its
		// submission record pins this intent and the returned generation)
		// before the apply stopped ahead of readback verification, names the
		// candidate record. The close re-reads the lock and releases only
		// that exact generation and content, so a submission that did not
		// persist refuses there.
		generation, err := failedApplyLockWriteGeneration(directory, prefix, raw)
		if err != nil {
			return fail(err.Error())
		}
		if generation == 0 {
			continue
		}
		if record.Client == nil || record.HeartbeatAt == nil || record.LeaseUntil == nil {
			return fail("incomplete lock record")
		}
		if newest.Client != nil && record.Client.HeartbeatSequence <= newest.Client.HeartbeatSequence {
			if record.Client.HeartbeatSequence == newest.Client.HeartbeatSequence {
				return fail("duplicate heartbeat")
			}
			continue
		}
		newest = record
		lock = provision.FailedApplyLock{Generation: generation, SHA256: record.RecordSHA256, HeartbeatAt: record.HeartbeatAt.UTC(), LeaseUntil: record.LeaseUntil.UTC(), ClosableAt: record.LeaseUntil.UTC().Add(provision.FailedApplyCloseMargin)}
	}
	if newest.Client == nil {
		return fail("no verified lock write")
	}
	return newest, lock, nil
}

// failedApplyLockWriteGeneration returns the provider generation one lock
// write journal establishes: its verification, else its submission bound to
// the exact intent bytes. Zero means the write never reached a provider
// response the apply accepted.
func failedApplyLockWriteGeneration(directory control.StateDirectory, prefix string, intent []byte) (uint64, error) {
	verification, err := directory.ReadRecord(prefix+".verification.json", control.MaxEnvelopeBytes)
	if err == nil {
		var verified struct {
			Schema      string
			Observation json.RawMessage
			Descriptor  control.ProviderObjectDescriptorV1
			ValidUntil  time.Time
		}
		if decodeVersionJSON(verification, &verified) != nil || verified.Schema != "DeploymentLockStoreVerificationV1" || verified.Descriptor.Generation == 0 {
			return 0, errors.New("malformed lock write verification")
		}
		return verified.Descriptor.Generation, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, errors.New("malformed lock write verification")
	}
	submission, err := directory.ReadRecord(prefix+".submission.json", control.MaxEnvelopeBytes)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	var submitted struct {
		Schema, IntentSHA256, ResponseSHA256, AdmissionSHA256 string
		Descriptor                                            control.ObjectDescriptor
	}
	digest := sha256.Sum256(intent)
	if err != nil || decodeVersionJSON(submission, &submitted) != nil || submitted.Schema != "DeploymentLockSubmissionV1" || submitted.IntentSHA256 != hex.EncodeToString(digest[:]) || submitted.Descriptor.Generation == 0 {
		return 0, errors.New("malformed lock write submission")
	}
	return uint64(submitted.Descriptor.Generation), nil
}

// failedApplySource is what the records of one failed apply establish.
type failedApplySource struct {
	apply     control.DeploymentApproval
	number    string
	lock      provision.FailedApplyLock
	resources []provision.TeardownResource
	uncertain []string
}

// readFailedApplySource refuses a completed, release-pending, already closed
// or non-disposable apply, and returns its last verified lock and what it
// created (verified) or may have created (uncertain).
func readFailedApplySource(directory control.StateDirectory, apply string) (failedApplySource, error) {
	fail := func(stage string) (failedApplySource, error) { return failedApplySource{}, failedApplyCloseStep(stage) }
	raw, err := directory.ReadRecord("deployment-approval-"+apply+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail("apply approval")
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil || approval.WorkflowID() != domain.ProvisioningWorkflowID || approval.Scope().OperationID != apply {
		return fail("apply approval")
	}
	var plan struct {
		Manifest struct {
			Metadata struct {
				Class string `json:"class"`
			} `json:"metadata"`
		} `json:"manifest"`
	}
	if json.Unmarshal(approval.PlanJSON(), &plan) != nil || plan.Manifest.Metadata.Class != "disposable" {
		return fail("manifest class is not disposable")
	}
	return readFailedApplyRecords(directory, approval)
}

// readFailedApplyRecords is readFailedApplySource after the class check.
func readFailedApplyRecords(directory control.StateDirectory, approval control.DeploymentApproval) (failedApplySource, error) {
	fail := func(stage string) (failedApplySource, error) { return failedApplySource{}, failedApplyCloseStep(stage) }
	apply := approval.Scope().OperationID
	number, err := approval.ReviewedProjectNumber()
	if err != nil {
		return fail("apply approval")
	}
	gate := "deployment-storage-admission-" + apply
	for _, name := range []string{gate + ".deployment-terminal-result.json", gate + ".deployment-terminal-intent.json", failedApplyClosureName(apply)} {
		if _, err := os.Lstat(filepath.Join(directory.Path(), name)); !errors.Is(err, os.ErrNotExist) {
			return fail("apply completed, release pending or already closed")
		}
	}
	if _, err := directory.ReadRecord(gate+".creation.json", control.MaxEnvelopeBytes+(1<<20)); err != nil {
		return fail("no control storage custody")
	}
	record, lock, err := failedApplyLastLock(directory, apply)
	if err != nil {
		return failedApplySource{}, err
	}
	if record.Project != approval.Scope().Project || record.Environment != approval.Scope().Environment || record.EnvelopeSHA256 != approval.Scope().EnvelopeSHA256 {
		return fail("lock records > foreign lock")
	}
	resources, uncertain, err := readTeardownRecords(directory, apply, true)
	if err != nil {
		return fail("resource records > " + strings.TrimPrefix(err.Error(), errTeardownInventory.Error()+": "))
	}
	var deletable []provision.TeardownResource
	for _, r := range resources {
		if !slices.Contains(teardownProtectedKinds, r.Kind) {
			deletable = append(deletable, r)
		}
	}
	if deletable == nil {
		deletable = []provision.TeardownResource{}
	}
	if uncertain == nil {
		uncertain = []string{}
	}
	return failedApplySource{apply: approval, number: number, lock: lock, resources: deletable, uncertain: uncertain}, nil
}

// FailedApplyCloseReviewOptions name the failed disposable apply to review.
type FailedApplyCloseReviewOptions struct {
	Directory        control.StateDirectory
	ApplyOperationID string
	OperationID      string
}

// ReviewFailedDisposableApply builds the canonical close review of one failed
// disposable apply from its own records. It reads no provider state, mutates
// nothing and authorizes nothing; the close re-reads the lock and refuses
// any difference.
func (c *ReadClient) ReviewFailedDisposableApply(ctx context.Context, o FailedApplyCloseReviewOptions) ([]byte, provision.FailedApplyCloseReview, error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return nil, provision.FailedApplyCloseReview{}, failedApplyCloseStep("inputs")
	}
	source, err := readFailedApplySource(o.Directory, o.ApplyOperationID)
	if err != nil {
		return nil, provision.FailedApplyCloseReview{}, err
	}
	return buildFailedApplyCloseReview(source, o.OperationID, c.clock().UTC())
}

func buildFailedApplyCloseReview(source failedApplySource, operation string, at time.Time) ([]byte, provision.FailedApplyCloseReview, error) {
	if at.Before(source.lock.ClosableAt) {
		return nil, provision.FailedApplyCloseReview{}, failedApplyCloseStep("apply may still be running: its lease has not ended plus the margin")
	}
	scope := source.apply.Scope()
	review := provision.FailedApplyCloseReview{
		Schema: "FailedApplyCloseReviewV1", Class: "disposable", Account: scope.Account, Project: scope.Project, ProjectNumber: source.number,
		Environment: scope.Environment, ApplyOperationID: scope.OperationID, OperationID: operation,
		ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: approvedAt(source.apply), ApplyPlan: source.apply.PlanJSON(),
		Lock: source.lock, CreatedAt: at, ValidUntil: at.Add(provision.FailedApplyCloseReviewValidity),
		Resources: source.resources, Uncertain: source.uncertain,
	}
	encoded, err := json.Marshal(review)
	if err != nil {
		return nil, provision.FailedApplyCloseReview{}, failedApplyCloseStep("review encoding")
	}
	parsed, err := provision.ParseFailedApplyCloseReview(encoded)
	if err != nil {
		return nil, provision.FailedApplyCloseReview{}, fmt.Errorf("%w: review: %w", errFailedApplyClose, err)
	}
	return encoded, parsed, nil
}

// FailedApplyCloseOptions are the reviewed inputs of one approved close.
type FailedApplyCloseOptions struct {
	Approval  control.DeploymentApproval
	Directory control.StateDirectory
	Version   string
}

// CloseFailedDisposableApply releases the expired, held lock of one failed
// disposable apply exactly as reviewed and records the closure that lets
// teardown delete what the apply verified creating. It checks the apply's
// manifest class first.
func (c *ReadClient) CloseFailedDisposableApply(ctx context.Context, o FailedApplyCloseOptions) (FailedApplyClosure, error) {
	review, err := o.Approval.ReviewedFailedApplyClose()
	if err != nil {
		return FailedApplyClosure{}, failedApplyCloseStep("approval")
	}
	if _, err := readFailedApplySource(o.Directory, review.ApplyOperationID); err != nil {
		return FailedApplyClosure{}, err
	}
	return c.closeFailedApply(ctx, o)
}

// closeFailedApply runs after the manifest class check.
func (c *ReadClient) closeFailedApply(ctx context.Context, o FailedApplyCloseOptions) (FailedApplyClosure, error) {
	fail := func(stage string) (FailedApplyClosure, error) {
		return FailedApplyClosure{}, failedApplyCloseStep(stage)
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || o.Version == "" {
		return fail("inputs")
	}
	review, err := o.Approval.ReviewedFailedApplyClose()
	now := c.clock().UTC()
	if err != nil || !o.Approval.ValidAt(now) || !review.ValidAt(now) {
		return fail("approval")
	}
	raw, err := o.Directory.ReadRecord("deployment-approval-"+review.ApplyOperationID+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail("apply approval")
	}
	apply, err := control.ParseDeploymentApproval(raw)
	if err != nil || apply.Scope().EnvelopeSHA256 != review.ApplyApprovalSHA256 {
		return fail("apply approval")
	}
	// The records must still say exactly what was reviewed.
	source, err := readFailedApplyRecords(o.Directory, apply)
	if err != nil {
		return FailedApplyClosure{}, err
	}
	left, _ := json.Marshal([]any{source.lock, source.resources, source.uncertain})
	right, _ := json.Marshal([]any{review.Lock, review.Resources, review.Uncertain})
	if !bytes.Equal(left, right) {
		return fail("records differ from the review")
	}
	if now.Before(review.Lock.ClosableAt) {
		return fail("apply may still be running: its lease has not ended plus the margin")
	}
	storage, err := openReleasedDeploymentStorage(c, o.Approval, o.Directory)
	if err != nil {
		return FailedApplyClosure{}, fmt.Errorf("%w: control storage: %w", errFailedApplyClose, err)
	}
	store, err := newDeploymentLockStore(c, o.Approval, storage.journal.directory, storage)
	if err != nil {
		return fail("lock store")
	}
	defer store.StopBackground()
	current, err := store.ReadExact(ctx)
	if err != nil {
		return FailedApplyClosure{}, fmt.Errorf("%w: lock read > %s: %w", errFailedApplyClose, storage.lockRefusal(err), err)
	}
	held := current.Record
	if current.Descriptor.Generation != review.Lock.Generation || current.SHA256 != review.Lock.SHA256 {
		// An earlier close of this apply may have released the lock but lost
		// its confirmation (live attempt 114). Adopt only that exact release.
		prior, ok := priorUncertainFailedApplyRelease(o.Directory, review, current, o.Version)
		if !ok {
			return fail("lock read > changed since the review")
		}
		return c.recordAdoptedFailedApplyRelease(o, storage, review, current, prior)
	}
	switch {
	case held.State != control.LockStateHeld || held.OperationID != review.ApplyOperationID || held.LeaseUntil == nil || !held.LeaseUntil.Equal(review.Lock.LeaseUntil):
		return fail("lock read > not the failed apply's held lock")
	case c.clock().UTC().Before(held.LeaseUntil.Add(provision.FailedApplyCloseMargin)):
		return fail("apply may still be running: its lease has not ended plus the margin")
	}
	if storage.journal.write("failed-apply-close-intent", struct {
		Schema, OperationID, ApplyOperationID string
		Lock                                  control.BootstrapLockHandleV2
		IntendedAt                            time.Time
	}{"FailedApplyCloseIntentV1", review.OperationID, review.ApplyOperationID, current, c.clock().UTC()}) != nil {
		return fail("close intent record")
	}
	released, err := control.ReleasedLockRecordV2(held, o.Version)
	if err != nil {
		return fail("released record")
	}
	store.mu.Lock()
	store.closing = &current
	store.closableAt = held.LeaseUntil.Add(provision.FailedApplyCloseMargin)
	store.mu.Unlock()
	handle, err := store.CompareAndSwap(ctx, current.Descriptor.Generation, released)
	if err != nil {
		_ = storage.journal.write("failed-apply-close-uncertain", struct{ Schema string }{"FailedApplyCloseUncertainV1"})
		return FailedApplyClosure{}, fmt.Errorf("%w: lock release > %s", errFailedApplyClose, storage.lockRefusal(err))
	}
	return c.recordFailedApplyClosure(o, storage, review, handle)
}

// recordFailedApplyClosure writes the closure that lets teardown proceed,
// for a release this close made or an adopted earlier release.
func (c *ReadClient) recordFailedApplyClosure(o FailedApplyCloseOptions, storage *releasedDeploymentStorage, review provision.FailedApplyCloseReview, handle control.BootstrapLockHandleV2) (FailedApplyClosure, error) {
	fail := func(stage string) (FailedApplyClosure, error) {
		return FailedApplyClosure{}, failedApplyCloseStep(stage)
	}
	closure := FailedApplyClosure{Schema: "DeploymentClosedAfterFailureV1", OperationID: review.ApplyOperationID, CloseOperationID: review.OperationID, ReleasedSHA256: handle.SHA256, Released: handle.Descriptor, Resources: review.Resources, Uncertain: review.Uncertain, ClosedAt: c.clock().UTC()}
	info, err := os.Lstat(o.Directory.Path())
	if err != nil {
		return fail("closure record")
	}
	applyJournal := &deploymentWriteJournalFiles{directory: o.Directory, directoryInfo: info, prefix: "deployment-storage-admission-" + review.ApplyOperationID, records: map[string]deploymentLockJournalFile{}}
	if applyJournal.write("deployment-terminal-closed", closure) != nil {
		return fail("closure record")
	}
	if storage.journal.write("failed-apply-close-result", closure) != nil {
		return fail("close result record")
	}
	return closure, nil
}

// failedApplyCloseIntentName matches an earlier close operation's intent.
var failedApplyCloseIntentName = regexp.MustCompile(`^deployment-operation-(op-[0-9a-f]{16})\.failed-apply-close-intent\.json$`)

// failedApplyReleaseWindow bounds how long after its intent an earlier
// close's own release write may have been created.
const failedApplyReleaseWindow = 2 * time.Minute

// priorUncertainFailedApplyRelease finds the one earlier close of this apply
// whose release outcome was recorded as uncertain, and confirms the live lock
// is exactly that release: the intent named the reviewed held lock, the live
// record is the released record derived from it, and the live object was
// created inside that close's write window (provider timestamps have
// millisecond precision, hence one second of slack). Anything else is refused.
func priorUncertainFailedApplyRelease(directory control.StateDirectory, review provision.FailedApplyCloseReview, current control.BootstrapLockHandleV2, version string) (string, bool) {
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		return "", false
	}
	found := ""
	for _, entry := range entries {
		match := failedApplyCloseIntentName.FindStringSubmatch(entry.Name())
		if match == nil || match[1] == review.OperationID {
			continue
		}
		raw, err := directory.ReadRecord(entry.Name(), control.MaxEnvelopeBytes)
		var intent struct {
			Schema, OperationID, ApplyOperationID string
			Lock                                  control.BootstrapLockHandleV2
			IntendedAt                            time.Time
		}
		if err != nil || json.Unmarshal(raw, &intent) != nil || intent.Schema != "FailedApplyCloseIntentV1" || intent.OperationID != match[1] || intent.ApplyOperationID != review.ApplyOperationID {
			continue
		}
		if found != "" {
			return "", false // more than one earlier close is not a single reviewed history
		}
		prefix := "deployment-operation-" + intent.OperationID
		uncertain, uncertainErr := directory.ReadRecord(prefix+".failed-apply-close-uncertain.json", control.MaxEnvelopeBytes)
		_, resultErr := directory.ReadRecord(prefix+".failed-apply-close-result.json", control.MaxEnvelopeBytes)
		var marker struct{ Schema string }
		if uncertainErr != nil || json.Unmarshal(uncertain, &marker) != nil || marker.Schema != "FailedApplyCloseUncertainV1" || resultErr == nil {
			return "", false
		}
		held := intent.Lock.Record
		if intent.Lock.Descriptor.Generation != review.Lock.Generation || intent.Lock.SHA256 != review.Lock.SHA256 || held.State != control.LockStateHeld || held.OperationID != review.ApplyOperationID {
			return "", false
		}
		released, err := control.ReleasedLockRecordV2(held, version)
		want, _ := json.Marshal(released)
		got, _ := json.Marshal(current.Record)
		created := current.Descriptor.TimeCreated
		if err != nil || !bytes.Equal(want, got) || current.Descriptor.Generation == review.Lock.Generation || created.Before(intent.IntendedAt.Add(-time.Second)) || created.After(intent.IntendedAt.Add(failedApplyReleaseWindow)) {
			return "", false
		}
		found = intent.OperationID
	}
	return found, found != ""
}

// recordAdoptedFailedApplyRelease records that this close adopted an earlier
// close's confirmed-by-readback release instead of writing the lock again.
func (c *ReadClient) recordAdoptedFailedApplyRelease(o FailedApplyCloseOptions, storage *releasedDeploymentStorage, review provision.FailedApplyCloseReview, current control.BootstrapLockHandleV2, prior string) (FailedApplyClosure, error) {
	if storage.journal.write("failed-apply-close-adopted", struct {
		Schema, OperationID, ApplyOperationID, PriorCloseOperationID string
		Released                                                     control.BootstrapLockHandleV2
		AdoptedAt                                                    time.Time
	}{"FailedApplyCloseAdoptedV1", review.OperationID, review.ApplyOperationID, prior, current, c.clock().UTC()}) != nil {
		return FailedApplyClosure{}, failedApplyCloseStep("adopted release record")
	}
	return c.recordFailedApplyClosure(o, storage, review, current)
}

// failedApplyCloseAdmitted reports whether this close operation recorded its
// intent to release the failed apply's lock.
func failedApplyCloseAdmitted(journal *deploymentWriteJournalFiles, operation string) bool {
	record, ok := journal.record("failed-apply-close-intent")
	var intent struct{ Schema, OperationID string }
	return ok && json.Unmarshal(record.data, &intent) == nil && intent.Schema == "FailedApplyCloseIntentV1" && intent.OperationID == operation
}
