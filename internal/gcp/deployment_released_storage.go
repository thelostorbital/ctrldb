// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

var errReleasedDeploymentStorage = errors.New("released deployment storage unavailable; preserve records and investigate")

// releasedDeploymentStorage reopens the original control bucket of one
// completed deployment for a later approved operation. It never creates or
// adopts storage: custody comes only from the original apply's own approval,
// creation record and recorded release in the same state directory, and
// every lock write freshly observes the bucket, guard and permissions.
type releasedDeploymentStorage struct {
	mu sync.Mutex
	// refusal is the fixed name of the check that last refused a lock-store
	// revalidation, reported by callers whose release failed.
	refusal              string
	read                 *ReadClient
	approval             control.DeploymentApproval
	apply                control.DeploymentApproval
	original             controlBucketSubmission
	guard                deploymentDeletionGuardRequest
	journal              *deploymentWriteJournalFiles
	last                 time.Time
	failed               bool
	restartCompletion    *originalVMRestartCompletion
	inspectionCompletion hostInspectionCompletion
	rotationHistory      *originalApplicationRotationHistory
}

// noteLockStoreRefusal records a failed lock-write step when no gate check
// already named the refusal (a gate refusal is the more specific cause).
func (s *releasedDeploymentStorage) noteLockStoreRefusal(stage string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refusal == "" {
		s.refusal = "lock write > " + stage
	}
}

// releasedBinding is what a later operation's review states about the
// completed apply it acts on.
type releasedBinding struct {
	ApplyOperationID, ApplyApprovalSHA256, ProjectNumber string
	ApplyPlan                                            []byte
	ApplyApprovedAt                                      time.Time
}

// releasedOperationBinding admits only the reviewed post-release workflows:
// disposable teardown, isolated restore rehearsal, data-disk growth and
// original-VM maintenance and explicitly approved host inspection. This binding only reopens original storage custody;
// each workflow still requires its own effect-boundary admission.
func releasedOperationBinding(a control.DeploymentApproval) (releasedBinding, error) {
	if teardown, err := a.ReviewedTeardown(); err == nil {
		return releasedBinding{teardown.ApplyOperationID, teardown.ApplyApprovalSHA256, teardown.ProjectNumber, teardown.ApplyPlan, teardown.ApplyApprovedAt}, nil
	}
	if restore, err := a.ReviewedRestore(); err == nil {
		return releasedBinding{restore.ApplyOperationID, restore.ApplyApprovalSHA256, restore.ProjectNumber, restore.ApplyPlan, restore.ApplyApprovedAt}, nil
	}
	if growth, err := a.ReviewedDiskGrowth(); err == nil {
		return releasedBinding{growth.ApplyOperationID, growth.ApplyApprovalSHA256, growth.ProjectNumber, growth.ApplyPlan, growth.ApplyApprovedAt}, nil
	}
	if maintenance, err := a.ReviewedVMMaintenance(); err == nil {
		return releasedBinding{maintenance.ApplyOperationID, maintenance.ApplyApprovalSHA256, maintenance.ProjectNumber, maintenance.ApplyPlan, maintenance.ApplyApprovedAt}, nil
	}
	if inspection, err := a.ReviewedHostInspection(); err == nil {
		return releasedBinding{inspection.ApplyOperationID, inspection.ApplyApprovalSHA256, inspection.ProjectNumber, inspection.ApplyPlan, inspection.ApplyApprovedAt}, nil
	}
	// A reviewed close reopens the custody of a failed apply that never
	// released its lock; it may only release that lock (deploymentLockStore).
	if closure, err := a.ReviewedFailedApplyClose(); err == nil {
		return releasedBinding{closure.ApplyOperationID, closure.ApplyApprovalSHA256, closure.ProjectNumber, closure.ApplyPlan, closure.ApplyApprovedAt}, nil
	}
	return releasedBinding{}, errReleasedDeploymentStorage
}

// openReleasedDeploymentStorage binds a current post-release approval to the
// completed apply it reviews. The apply approval must hash to the reviewed
// digest and carry the reviewed plan; the control creation record is
// validated against that approval at its own historical lifetime.
func openReleasedDeploymentStorage(c *ReadClient, a control.DeploymentApproval, directory control.StateDirectory) (*releasedDeploymentStorage, error) {
	review, err := releasedOperationBinding(a)
	if err != nil {
		return nil, errReleasedDeploymentStorage
	}
	return openReleasedDeploymentStorageWithBinding(c, a, directory, review)
}

func openReleasedDeploymentStorageWithBinding(c *ReadClient, a control.DeploymentApproval, directory control.StateDirectory, review releasedBinding) (*releasedDeploymentStorage, error) {
	fail := func() (*releasedDeploymentStorage, error) { return nil, errReleasedDeploymentStorage }
	if c == nil || c.clock == nil || c.boundary == nil {
		return fail()
	}
	at := c.clock().UTC()
	if !a.ValidAt(at) {
		return fail()
	}
	applyRaw, err := directory.ReadRecord("deployment-approval-"+review.ApplyOperationID+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail()
	}
	apply, err := control.ParseDeploymentApproval(applyRaw)
	if err != nil || apply.WorkflowID() != domain.ProvisioningWorkflowID {
		return fail()
	}
	scope, applied := a.Scope(), apply.Scope()
	if applied.EnvelopeSHA256 != review.ApplyApprovalSHA256 || applied.OperationID != review.ApplyOperationID || !bytes.Equal(apply.PlanJSON(), review.ApplyPlan) || applied.Account != scope.Account || applied.Project != scope.Project || applied.Environment != scope.Environment {
		return fail()
	}
	consent, ok := apply.StorageConsent()
	number, numberErr := apply.ReviewedProjectNumber()
	var policy deploymentDeletionGuardWire
	if !ok || numberErr != nil || json.Unmarshal(consent.GuardPolicy, &policy) != nil || number != review.ProjectNumber {
		return fail()
	}
	guard := deploymentDeletionGuardRequest{Account: scope.Account, Project: scope.Project, ProjectNumber: number, PolicyID: policy.Name[strings.LastIndex(policy.Name, "/")+1:], Original: bytes.Clone(consent.GuardPolicy)}
	if _, err := parseDeploymentDeletionGuard(guard.Original, guard, at); err != nil {
		return fail()
	}
	prefix := "deployment-storage-admission-" + applied.OperationID
	creation, err := directory.ReadRecord(prefix+".creation.json", control.MaxEnvelopeBytes+(1<<20))
	if err != nil {
		return fail()
	}
	// The creation record was verified while the apply approval was live; its
	// last valid instant is the historical reference, never the current time.
	original, err := controlSubmissionFromCreation(creation, apply, apply.ValidUntil().Add(-time.Nanosecond))
	if err != nil || original.projectNumber != review.ProjectNumber {
		return fail()
	}
	terminal, err := directory.ReadRecord(prefix+".deployment-terminal-result.json", 1<<20)
	var completion DeploymentCompletion
	_, closeErr := a.ReviewedFailedApplyClose()
	_, teardownErr := a.ReviewedTeardown()
	switch {
	case closeErr == nil:
		// The close is for an apply that never completed or released.
		if err == nil {
			return fail()
		}
		terminal = nil
	case err != nil && teardownErr == nil:
		// Teardown of a failed apply needs its recorded, verified closure.
		closure, closeErr := readFailedApplyClosure(directory, applied.OperationID)
		if closeErr != nil {
			return fail()
		}
		terminal, _ = json.Marshal(closure)
	case err != nil || json.Unmarshal(terminal, &completion) != nil || completion.Schema != "DeploymentCompletionV1" || completion.OperationID != applied.OperationID || completion.ReleasedSHA256 == "":
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	journal := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-operation-" + scope.OperationID, records: map[string]deploymentLockJournalFile{}}
	if journal.write("review", struct {
		Schema                                                string
		Approval                                              json.RawMessage
		ApplyApprovalSHA256, CreationSHA256, CompletionSHA256 string
		OpenedAt                                              time.Time
	}{"DeploymentOperationStorageReviewV1", a.JSON(), applied.EnvelopeSHA256, backupHash(creation), backupHash(terminal), at}) != nil {
		return fail()
	}
	return &releasedDeploymentStorage{read: c, approval: a, apply: apply, original: original, guard: guard, journal: journal, last: at}, nil
}

// RevalidateLockStore admits the new operation's acquisition, renewal, and
// its release after its own terminal intent. Every call freshly observes the
// original bucket, deletion guard and lock permissions.
func (s *releasedDeploymentStorage) RevalidateLockStore(ctx context.Context, a control.DeploymentApproval, owned *control.BootstrapLockHandleV2, next *control.LockRecordV2) (deploymentControlAccess, []byte, time.Time, error) {
	if s == nil {
		return deploymentControlAccess{}, nil, time.Time{}, errReleasedDeploymentStorage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(stage string) (deploymentControlAccess, []byte, time.Time, error) {
		if !abandonedCustodyRefresh(ctx) {
			s.failed = true
			s.refusal = stage
		}
		return deploymentControlAccess{}, nil, time.Time{}, errReleasedDeploymentStorage
	}
	if s.failed || ctx == nil || ctx.Err() != nil || !bytes.Equal(a.JSON(), s.approval.JSON()) {
		return fail("release inputs")
	}
	at := s.read.clock().UTC()
	if at.Before(s.last) || !a.ValidAt(at) || !s.journal.unchanged() || !s.transitionAdmitted(a, owned, next) {
		return fail("terminal intent")
	}
	if _, err := a.ReviewedApplicationRotation(); err == nil {
		if !s.rotationHistory.matches(a, at) || next != nil && next.State == control.LockStateReleased {
			// Rotation release needs its own verified lifecycle completion. A
			// terminal-intent file or completed credential is never sufficient.
			return fail("rotation lifecycle")
		}
	} else if s.rotationHistory != nil {
		return fail("rotation history")
	}
	until := a.ValidUntil()
	maintenanceRelease := false
	inspectionRelease := false
	stage := "lease-acquisition"
	if owned != nil {
		parsed, err := control.ParseLockRecordV2(owned.Bytes)
		encoded, _ := json.Marshal(owned.Record)
		original, _ := json.Marshal(parsed)
		if err != nil || !bytes.Equal(encoded, original) || !deploymentLiveLockMatchesApproval(owned.Record, a, at) || owned.Record.State != control.LockStateHeld || owned.Descriptor.Generation == 0 {
			return fail("held lock record")
		}
		if owned.Record.LeaseUntil.Before(until) {
			until = *owned.Record.LeaseUntil
		}
		stage = "lease-maintenance"
		if next != nil && next.State == control.LockStateReleased {
			stage = "lease-release"
			if _, err := a.ReviewedHostInspection(); err == nil {
				inspectionRelease = true
				if s.inspectionCompletion == nil {
					return fail("inspection completion missing")
				}
				if _, err := s.inspectionCompletion.result(at); err != nil {
					return fail("inspection completion before access check")
				}
				until = maintenanceEarliestDeadline(at, until, s.inspectionCompletion.deadline())
				if until.IsZero() {
					return fail("inspection completion deadline")
				}
			}
			if _, err := a.ReviewedVMMaintenance(); err == nil {
				maintenanceRelease = true
				if _, err := s.restartCompletion.result(at); err != nil {
					return fail("restart completion before access check")
				}
				until = maintenanceEarliestDeadline(at, until, s.restartCompletion.until)
				if until.IsZero() {
					return fail("restart completion deadline")
				}
			}
		}
	}
	access, err := s.read.observeDeploymentControlAccessWithOriginalRotation(ctx, a, s.original.original, &s.guard, s.rotationHistory)
	finished := s.read.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(at) || !finished.Before(until) || !a.ValidAt(finished) || !s.journal.unchanged() || access.projectNumber != s.original.projectNumber || !access.guardedFor(a, s.original.original, s.guard, finished) {
		return fail("access check window")
	}
	if inspectionRelease {
		if _, err := s.inspectionCompletion.result(finished); err != nil {
			return fail("inspection completion after access check")
		}
	}
	if maintenanceRelease {
		if _, err := s.restartCompletion.result(finished); err != nil {
			return fail("restart completion after access check")
		}
	}
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	receipt, err := json.Marshal(struct {
		Schema, Stage, ApprovalSHA256, ReviewSHA256, GuardSHA256 string
		ValidUntil                                               time.Time
	}{"DeploymentOperationStorageAdmissionV1", stage, a.Scope().EnvelopeSHA256, backupHash(s.journal.data("review")), backupHash(s.guard.Original), until})
	if err != nil {
		return fail("admission receipt")
	}
	s.last = finished
	return access, receipt, until, nil
}

func (s *releasedDeploymentStorage) RevalidateDeploymentOwnership(ctx context.Context, a control.DeploymentApproval) ([]byte, time.Time, error) {
	_, receipt, until, err := s.RevalidateLockStore(ctx, a, nil, nil)
	return receipt, until, err
}

var _ deploymentLockStoreGate = (*releasedDeploymentStorage)(nil)
var _ control.DeploymentOwnershipRevalidator = (*releasedDeploymentStorage)(nil)

// releasedDeploymentOwnership is one live actor of a later operation on a
// completed deployment. A failed binding stops renewal but preserves the
// remote held lock for investigation.
type releasedDeploymentOwnership struct {
	storage *releasedDeploymentStorage
	store   *deploymentLockStore
	manager *control.OwnershipManager
	binding *control.DeploymentOwnership
}

func acquireReleasedDeploymentOwnership(ctx context.Context, s *releasedDeploymentStorage, holder control.BootstrapHolderV1, version string) (*releasedDeploymentOwnership, error) {
	if s == nil || s.read == nil {
		return nil, errReleasedDeploymentStorage
	}
	store, err := newDeploymentLockStore(s.read, s.approval, s.journal.directory, s)
	if err != nil {
		return nil, err
	}
	// Renewals continue while the full gate renews custody. Without this the
	// gate ran inside a renewal: in live attempt 184 (29 Dec 2026) it waited 45 s
	// for the shared Troubleshooter quota and the host request lapsed.
	store.refreshes = true
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{
		Context: ctx, Approval: s.approval, Holder: holder, Directory: s.journal.directory,
		Store: store, Revalidator: s, CLIVersion: version, Clock: s.read.clock,
	})
	if err != nil {
		return nil, store.namedAcquisitionFailure(err)
	}
	binding, err := control.BindDeploymentOwnership(ctx, manager, s.approval.Scope())
	if err != nil {
		_ = manager.Stop(context.Background())
		return nil, store.namedAcquisitionFailure(err)
	}
	return &releasedDeploymentOwnership{s, store, manager, binding}, nil
}

// transitionAdmitted admits the lock write of the current approval. A reviewed
// close may only release the failed apply's lock after recording its intent:
// it never acquires or renews. Every other workflow keeps its own rule.
func (s *releasedDeploymentStorage) transitionAdmitted(a control.DeploymentApproval, owned *control.BootstrapLockHandleV2, next *control.LockRecordV2) bool {
	if _, err := a.ReviewedFailedApplyClose(); err == nil {
		return next == nil || owned == nil && next.State == control.LockStateReleased && failedApplyCloseAdmitted(s.journal, a.Scope().OperationID)
	}
	return leaseTransitionAdmitted(s.journal, a.Scope().OperationID, owned, next)
}
