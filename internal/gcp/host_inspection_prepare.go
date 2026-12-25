// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// errRestartPITRSpan refuses a restart proposal before any record or lock.
var errRestartPITRSpan = errors.New("restart review refused; nothing was changed")

var errHostInspectionPrepare = errors.New("approved host inspection did not complete and release ownership; preserve records and investigate")

// prepareRefusal names the fixed local check that refused while finishing a
// prepared review; it still matches errHostInspectionPrepare.
func prepareRefusal(stage string) error {
	return fmt.Errorf("%w (refused at %s)", errHostInspectionPrepare, stage)
}

// This workflow explicitly obtains a temporary credential. The existing
// ReviewOriginalVMMaintenance API remains read-only and accepts supplied access.
type OriginalVMMaintenancePreparationOptions struct {
	Directory                                control.StateDirectory
	InspectionApproval                       control.DeploymentApproval
	RecoveryOperationID, OperationID, Action string
	WorkloadJSON                             []byte
	Holder                                   control.BootstrapHolderV1
	Version                                  string
}

type OriginalVMMaintenancePreparationResult struct {
	InspectionOperationID string
	Preview               OriginalVMMaintenancePreview
	Released              bool
}

type preparedVMReviewDocument struct {
	Schema, InspectionOperationID, InspectionApprovalSHA256, IntentSHA256, CredentialReadySHA256 string
	Review, Evidence, RunningForecast, RetainedForecast, Ownership                               json.RawMessage
	CompletedAt, ValidUntil                                                                      time.Time
}

// Only a running inspection constructs this capability. A serialized review or
// terminal intent cannot independently authorize release of the environment.
type hostInspectionPreparationCompletion struct {
	history            *hostInspectionHistory
	maintenance        *originalVMMaintenanceHistory
	approval           control.DeploymentApproval
	owner              *control.DeploymentOwnership
	credential         hostInspectionCredential
	journal            *deploymentWriteJournalFiles
	preview            OriginalVMMaintenancePreview
	data               []byte
	completedAt, until time.Time
	// releaseUntil bounds the terminal record and the lock release: the
	// approval and the inspection credential, not the one-minute observations
	// the completed review was built from (owner decision, 5 Dec 2026). The
	// review itself was written while every observation was fresh.
	releaseUntil time.Time
	consumed     bool
}

// Both implementations are package-private live capabilities, never imported
// completion records or caller-supplied release predicates.
type hostInspectionCompletion interface {
	result(time.Time) ([]byte, error)
	deadline() time.Time
}

func (v *hostInspectionPreparationCompletion) deadline() time.Time { return v.releaseUntil }

func (v *hostInspectionPreparationCompletion) result(now time.Time) ([]byte, error) {
	if v == nil || v.consumed || v.owner == nil || v.journal == nil || !iamValidUTC(now) || now.Before(v.completedAt) || !now.Before(v.releaseUntil) || !hostInspectionApprovalMatches(v.history, v.approval, now) || v.maintenance == nil || !v.maintenance.current(now) || !v.credential.matches(v.history, v.approval, now) || !v.journal.unchanged() || !bytes.Equal(v.data, v.journal.records["completed"].data) || len(v.data) == 0 || !preparedVMPreviewMatches(v.maintenance, v.preview, v.completedAt) {
		return nil, prepareRefusal("completion no longer current")
	}
	return bytes.Clone(v.data), nil
}

func preparedVMPreviewMatches(h *originalVMMaintenanceHistory, p OriginalVMMaintenancePreview, now time.Time) bool {
	if h == nil || !h.current(now) || !now.Before(p.evidenceUntil) || !p.cost.current(h.basis, now) || p.review.Cost != p.cost.cost {
		return false
	}
	raw, err := json.Marshal(p.review)
	if err != nil || !bytes.Equal(raw, p.document) || backupHash(raw) != h.digest || p.review.Cost.RunningForecastSHA256 != backupHash(p.cost.running) || p.review.Cost.RetainedForecastSHA256 != backupHash(p.cost.retained) {
		return false
	}
	var e vmMaintenancePreviewEvidence
	if !canonicalGrowthRecord(p.evidence, &e) || e.Schema != "OriginalVMMaintenancePreviewEvidenceV1" || e.ReviewSHA256 != h.digest || e.SourceSHA256 != h.basis.sourceSHA || e.RecoveryRecordsSHA256 != h.basis.recoveryRecordsSHA || e.ResourceObservationSHA256 != p.review.ResourceObservationSHA256 || e.ServiceEvidenceSHA256 != p.review.ServiceEvidenceSHA256 || e.RunningForecastSHA256 != p.review.Cost.RunningForecastSHA256 || e.RetainedForecastSHA256 != p.review.Cost.RetainedForecastSHA256 || backupHash(e.ResourceObservation) != e.ResourceObservationSHA256 || !e.ObservedAt.Equal(p.review.CreatedAt) || !e.ValidUntil.Equal(p.evidenceUntil) || e.ObservedAt.After(now) || e.ValidUntil.After(p.review.ValidUntil) || e.ValidUntil.After(p.review.Cost.ValidUntil) {
		return false
	}
	draft, ok := h.observationDraft(now)
	return ok && draft.digest == e.DraftSHA256
}

// PrepareOriginalVMMaintenanceReview obtains only inspection access under the
// explicitly approved inspection operation, records the actual review and then
// releases that owner. It never approves or executes the proposed VM action.
func (c *ReadClient) PrepareOriginalVMMaintenanceReview(ctx context.Context, o OriginalVMMaintenancePreparationOptions) (result OriginalVMMaintenancePreparationResult, err error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || o.Version == "" || !growthOperationPattern.MatchString(o.OperationID) || !growthOperationPattern.MatchString(o.RecoveryOperationID) || (o.Action != "stop" && o.Action != "restart") {
		return result, errHostInspectionPrepare
	}
	o.WorkloadJSON = bytes.Clone(o.WorkloadJSON)
	a := o.InspectionApproval
	started := c.clock().UTC()
	h, err := readHostInspectionHistory(o.Directory, a.PlanJSON(), started)
	if err != nil || h.review.Purpose != provision.HostInspectionVMMaintenancePurpose || !hostInspectionApprovalMatches(h, a, started) || o.OperationID == a.Scope().OperationID || o.OperationID == h.review.ApplyOperationID || o.RecoveryOperationID == a.Scope().OperationID || o.OperationID == o.RecoveryOperationID {
		return result, errHostInspectionPrepare
	}
	input, err := parseVMMaintenanceWorkloadInput(o.WorkloadJSON)
	if err != nil || input.Account != h.review.Account || input.Project != h.review.Project || input.ApplyOperationID != h.review.ApplyOperationID {
		return result, errHostInspectionPrepare
	}
	basis, err := readDiskGrowthBasis(o.Directory, h.review.ApplyOperationID, o.RecoveryOperationID, started)
	if err != nil || basis.boot.grant.SessionKeySHA256() != h.review.SessionKeySHA256 || basis.source.host != h.source.host {
		return result, errHostInspectionPrepare
	}
	if _, err = checkGrowthMonthlyWorkload(basis.source, input.Workload, input.Month, started); err != nil {
		return result, err
	}
	// Refused here, before the intent, the lock and the certificate, because the
	// review itself could never be approved.
	if policy, err := basis.source.plan.DiskGrowthBackupPolicy(input.Month, approvedAt(basis.source.approval)); err != nil {
		return result, errHostInspectionPrepare
	} else if o.Action == "restart" && policy.PITREnabled && !vmmaintenance.SupportsRestartPITRSpan(policy.PITRSpanMinutes) {
		return result, fmt.Errorf("%w: a restart waits for one new PITR chunk, so spec.pbm.pitr.oplogSpanMin must be at most %d minutes; this deployment uses %d",
			errRestartPITRSpan, vmmaintenance.MaxRestartPITRSpanMinutes, policy.PITRSpanMinutes)
	}
	checked := c.clock().UTC()
	if ctx.Err() != nil || checked.Before(started) || !h.current(checked) || !basis.current(checked) {
		return result, errHostInspectionPrepare
	}
	// The inspection reads the host over an IAP tunnel. Check the local gcloud
	// before the intent record, the lock or the certificate.
	if err := c.boundary.pinTunnelAtEntry(ctx); err != nil {
		return result, fmt.Errorf("%w: %w", errHostInspectionPrepare, err)
	}
	info, err := os.Lstat(o.Directory.Path())
	if err != nil {
		return result, errHostInspectionPrepare
	}
	journal := &deploymentWriteJournalFiles{directory: o.Directory, directoryInfo: info, prefix: "deployment-host-inspection-" + a.Scope().OperationID + "-review", records: map[string]deploymentLockJournalFile{}}
	if err = journal.write("intent", struct {
		Schema, ApprovalSHA256, OperationID, RecoveryOperationID, Action, WorkloadSHA256 string
		At                                                                               time.Time
	}{"HostInspectionPreparationIntentV1", a.Scope().EnvelopeSHA256, o.OperationID, o.RecoveryOperationID, o.Action, backupHash(o.WorkloadJSON), started}); err != nil {
		return result, err
	}
	c.reuseIdentities()
	storage, err := openReleasedDeploymentStorage(c, a, o.Directory)
	if err != nil {
		return result, err
	}
	owned, err := acquireReleasedDeploymentOwnership(ctx, storage, o.Holder, o.Version)
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			_ = owned.manager.Stop(context.Background())
		}
	}()
	now := c.clock().UTC()
	if now.Before(started) || ctx.Err() != nil || !h.current(now) {
		return result, errHostInspectionPrepare
	}
	// The stage holds the lock for the whole preview; the administrator
	// credential is issued inside it only when the preview reaches its host
	// reads, so the credential's lifetime covers the host work alone.
	stageUntil := maintenanceEarliestDeadline(now, a.ValidUntil(), now.Add(c.evidenceTTL))
	if stageUntil.IsZero() {
		return result, errHostInspectionPrepare
	}
	var credential hostInspectionCredential
	var credentialJournal *hostInspectionCredentialJournal
	// issueErr keeps the issuance failure (for example an uncertain certificate
	// request that must not be retried) for the operator.
	var issueErr error
	var preview OriginalVMMaintenancePreview
	evidence, err := control.DuringHostInspectionStage(ctx, owned.binding, a, stageUntil, func(callCtx context.Context) error {
		if !journal.unchanged() {
			return errHostInspectionPrepare
		}
		issue := func(issueCtx context.Context) (hosttransport.Request, error) {
			at := c.clock().UTC()
			until := at.Add(provision.HostInspectionCredentialLifetime)
			if a.ValidUntil().Before(until) {
				until = a.ValidUntil()
			}
			if credentialJournal != nil || !journal.unchanged() {
				return hosttransport.Request{}, errHostInspectionPrepare
			}
			j, err := prepareHostInspectionCredentialJournal(o.Directory, h, a, at, until)
			if err != nil {
				issueErr = err
				return hosttransport.Request{}, err
			}
			credentialJournal = j
			issued, err := c.issueHostInspectionCredential(issueCtx, j, owned.binding)
			if err != nil {
				issueErr = err
				return hosttransport.Request{}, err
			}
			if !issued.matches(h, a, c.clock().UTC()) {
				return hosttransport.Request{}, errHostInspectionPrepare
			}
			credential = issued
			return issued.access, nil
		}
		var readErr error
		preview, readErr = c.ReviewOriginalVMMaintenance(withFreshReads(callCtx), OriginalVMMaintenancePreviewOptions{Directory: o.Directory, Account: h.review.Account, Project: h.review.Project, ApplyOperationID: h.review.ApplyOperationID, RecoveryOperationID: o.RecoveryOperationID, OperationID: o.OperationID, Action: o.Action, WorkloadJSON: o.WorkloadJSON, HostAccess: issue})
		return readErr
	})
	now = c.clock().UTC()
	if issueErr != nil {
		return result, issueErr
	}
	if err != nil || ctx.Err() != nil || credentialJournal == nil || !evidence.FreshAt(now) || !credential.matches(h, a, now) || !journal.unchanged() {
		return result, errHostInspectionPrepare
	}
	maintenance, err := readOriginalVMMaintenanceHistory(o.Directory, preview.JSON(), now)
	if err != nil || !preparedVMPreviewMatches(maintenance, preview, now) || maintenance.review.OperationID != o.OperationID || maintenance.review.RecoveryOperationID != o.RecoveryOperationID || maintenance.review.Action != o.Action {
		return result, errHostInspectionPrepare
	}
	until := maintenanceEarliestDeadline(now, a.ValidUntil(), credential.access.ExpiresAt, preview.evidenceUntil)
	if until.IsZero() {
		return result, errHostInspectionPrepare
	}
	document := preparedVMReviewDocument{"HostInspectionPreparationCompletedV1", a.Scope().OperationID, a.Scope().EnvelopeSHA256, backupHash(journal.records["intent"].data), backupHash(credentialJournal.records["ready"].data), preview.JSON(), preview.EvidenceJSON(), preview.RunningForecastJSON(), preview.RetainedForecastJSON(), evidence.JSON(), now, until}
	if err = journal.write("completed", document); err != nil {
		return result, err
	}
	releaseUntil := maintenanceEarliestDeadline(now, a.ValidUntil(), credential.access.ExpiresAt)
	if releaseUntil.IsZero() {
		return result, errHostInspectionPrepare
	}
	completion := &hostInspectionPreparationCompletion{history: h, maintenance: maintenance, approval: a, owner: owned.binding, credential: credential, journal: journal, preview: preview, data: bytes.Clone(journal.records["completed"].data), completedAt: now, until: until, releaseUntil: releaseUntil}
	return c.finishHostInspectionPreparation(ctx, storage, owned.binding, owned.manager, completion)
}

func (c *ReadClient) finishHostInspectionPreparation(ctx context.Context, storage *releasedDeploymentStorage, owner *control.DeploymentOwnership, manager *control.OwnershipManager, completion *hostInspectionPreparationCompletion) (result OriginalVMMaintenancePreparationResult, err error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || storage == nil || storage.journal == nil || owner == nil || manager == nil || completion == nil || completion.owner != owner {
		return result, prepareRefusal("finish inputs")
	}
	journal := storage.journal
	for _, kind := range []string{"deployment-terminal-intent", "deployment-terminal-result", "deployment-terminal-uncertain"} {
		if _, e := os.Lstat(journal.path(kind)); !errors.Is(e, os.ErrNotExist) {
			return result, prepareRefusal("terminal records already present")
		}
	}
	if _, err = completion.result(c.clock().UTC()); err != nil {
		return result, err
	}
	if _, err = owner.Observe(ctx); err != nil {
		return result, err
	}
	data, err := completion.result(c.clock().UTC())
	if err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, prepareRefusal("completion after ownership check")
	}
	result = OriginalVMMaintenancePreparationResult{InspectionOperationID: completion.approval.Scope().OperationID, Preview: completion.preview}
	if err = journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", result.InspectionOperationID, backupHash(data), c.clock().UTC()}); err != nil {
		return result, err
	}
	if _, err = completion.result(c.clock().UTC()); err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, prepareRefusal("completion after terminal intent")
	}
	storage.mu.Lock()
	if storage.inspectionCompletion != nil || storage.approval.Scope() != completion.approval.Scope() {
		storage.mu.Unlock()
		return result, prepareRefusal("inspection completion slot")
	}
	storage.inspectionCompletion = completion
	storage.mu.Unlock()
	released, releaseErr := manager.Release(ctx)
	storage.mu.Lock()
	completion.consumed = true
	storage.mu.Unlock()
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		storage.mu.Lock()
		refusal := storage.refusal
		storage.mu.Unlock()
		if refusal == "" {
			refusal = ownershipReleaseFailure(releaseErr)
		}
		stage := "lock release > " + refusal
		return result, prepareRefusal(stage)
	}
	if err = journal.write("deployment-terminal-result", struct {
		Schema, OperationID, ReleasedSHA256, CompletionSHA256 string
		Released                                              control.ProviderObjectDescriptorV1
		CompletedAt                                           time.Time
	}{"HostInspectionPreparationLifecycleCompletedV1", result.InspectionOperationID, released.SHA256, backupHash(data), released.Descriptor, c.clock().UTC()}); err != nil {
		return result, err
	}
	result.Released = true
	return result, nil
}

// ownershipReleaseFailure names, in fixed text, why a release failed before
// any lock-store step refused (ownership errors may wrap provider text).
func ownershipReleaseFailure(err error) string {
	switch {
	case err == nil:
		return "no release record"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, control.ErrInvalidBootstrapRecord):
		return "ownership state"
	case errors.Is(err, control.ErrInvalidStoreRequest):
		return "ownership manager"
	case errors.Is(err, control.ErrPreconditionFailed):
		return "generation changed"
	default:
		return "store"
	}
}
