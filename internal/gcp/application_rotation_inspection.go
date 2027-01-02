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
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type OriginalApplicationRotationPreparationOptions struct {
	Directory            control.StateDirectory
	InspectionApproval   control.DeploymentApproval
	OperationID, Profile string
	Lifecycle            hostoperation.ApplicationRotationLifecycle
	ReviewValidity       time.Duration
	Holder               control.BootstrapHolderV1
	Version              string
}

type OriginalApplicationRotationPreparationResult struct {
	InspectionOperationID string
	Preview               OriginalApplicationRotationPreview
	Released              bool
}

type preparedApplicationRotationReviewDocument struct {
	Schema, InspectionOperationID, InspectionApprovalSHA256, IntentSHA256, CredentialReadySHA256 string
	Review, Evidence, Ownership                                                                  json.RawMessage
	CompletedAt, ValidUntil                                                                      time.Time
}

// Only this process's continuously owned preparation constructs the release
// capability. A saved review or completion record cannot reconstruct it.
type applicationRotationInspectionCompletion struct {
	history     *hostInspectionHistory
	application *ApplicationHistory
	approval    control.DeploymentApproval
	owner       *control.DeploymentOwnership
	credential  hostInspectionCredential
	journal     *deploymentWriteJournalFiles
	preview     OriginalApplicationRotationPreview
	data        []byte
	completedAt time.Time
	// releaseUntil bounds the terminal record and the lock release by the
	// approval and the inspection credential, as for the maintenance review
	// (hostInspectionPreparationCompletion). The review itself was written
	// while every observation was fresh.
	releaseUntil time.Time
	consumed     bool
}

// rotationPrepareRefusal names the local check that refused; like the
// maintenance review's, it still matches errHostInspectionPrepare.
func rotationPrepareRefusal(stage string) error { return prepareRefusal("rotation " + stage) }

func (v *applicationRotationInspectionCompletion) deadline() time.Time { return v.releaseUntil }
func (v *applicationRotationInspectionCompletion) result(now time.Time) ([]byte, error) {
	if v == nil || v.consumed || v.owner == nil || v.journal == nil || !iamValidUTC(now) || now.Before(v.completedAt) || !now.Before(v.releaseUntil) || !hostInspectionApprovalMatches(v.history, v.approval, now) || v.history.review.Purpose != provision.HostInspectionApplicationRotationPurpose || !v.credential.matches(v.history, v.approval, now) || !v.journal.unchanged() || len(v.data) == 0 || !bytes.Equal(v.data, v.journal.records["completed"].data) || !preparedApplicationRotationPreviewMatches(v.application, v.preview, v.completedAt) {
		return nil, rotationPrepareRefusal("completed review or its credential")
	}
	return bytes.Clone(v.data), nil
}

func preparedApplicationRotationPreviewMatches(h *ApplicationHistory, p OriginalApplicationRotationPreview, now time.Time) bool {
	if h == nil || h.source == nil || h.grant == nil || !iamValidUTC(now) || !now.Before(p.evidenceUntil) || !h.source.unchanged() || backupHash(h.data) != h.digest {
		return false
	}
	r, err := hostoperation.ParseApplicationRotationReview(p.document, now)
	if err != nil || r.Schema != "ApplicationRotationReviewV2" {
		return false
	}
	scope := h.source.approval.Scope()
	if r.Account != scope.Account || r.Environment != scope.Environment || r.ApplyOperationID != scope.OperationID || r.Observation.Resources != h.grant.Configuration().Resources || r.ApplyCompletionSHA256 != backupHash(h.source.file("deployment-storage-admission-"+scope.OperationID+".deployment-terminal-result.json")) || r.EnrollmentSHA256 != backupHash(h.source.file("deployment-host-enrollment-"+scope.OperationID+".receipt.json")) {
		return false
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return false
	}
	var e applicationRotationPreviewEvidence
	if !canonicalGrowthRecord(p.evidence, &e) || e.Schema != "OriginalApplicationRotationPreviewEvidenceV1" || e.ReviewSHA256 != backupHash(p.document) || e.HistorySHA256 != h.digest || e.UserInspectionSHA256 != backupHash(e.UserInspection) || e.SecretAccessSHA256 != backupHash(e.SecretAccess) || e.ProtectionSHA256 != backupHash(e.Protection) || e.ProtectionSHA256 != r.ProtectionSHA256 || !e.ObservedAt.Equal(r.CreatedAt) || e.StartedAt.After(e.ObservedAt) || !e.ValidUntil.Equal(p.evidenceUntil) || e.ValidUntil.After(r.ValidUntil) || e.ValidUntil.After(r.Observation.ValidUntil) || !r.Observation.MatchesOriginal(h.grant, desired, h.receipt, e.StartedAt, now) {
		return false
	}
	observed, err := json.Marshal(r.Observation)
	if err != nil || !bytes.Equal(observed, e.UserInspection) {
		return false
	}
	files, err := json.Marshal(h.source.files)
	return err == nil && backupHash(files) == e.SourceSHA256
}

// PrepareOriginalApplicationRotationReview obtains temporary inspection access
// under its purpose-bound approval, records the review, then verifies release.
// It never approves or executes the proposed credential rotation.
func (c *ReadClient) PrepareOriginalApplicationRotationReview(ctx context.Context, o OriginalApplicationRotationPreparationOptions) (OriginalApplicationRotationPreparationResult, error) {
	return c.prepareOriginalApplicationRotationReview(ctx, o, c.ReviewOriginalApplicationRotation)
}

func (c *ReadClient) prepareOriginalApplicationRotationReview(ctx context.Context, o OriginalApplicationRotationPreparationOptions, read func(context.Context, OriginalApplicationRotationPreviewOptions) (OriginalApplicationRotationPreview, error)) (result OriginalApplicationRotationPreparationResult, err error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || read == nil || o.Version == "" || !growthOperationPattern.MatchString(o.OperationID) || !o.Lifecycle.ValidFor(o.ReviewValidity) {
		return result, errHostInspectionPrepare
	}
	o.Lifecycle.HealthChecks = slices.Clone(o.Lifecycle.HealthChecks)
	a := o.InspectionApproval
	started := c.clock().UTC()
	h, err := readHostInspectionHistory(o.Directory, a.PlanJSON(), started)
	if err != nil || h.review.Purpose != provision.HostInspectionApplicationRotationPurpose || !hostInspectionApprovalMatches(h, a, started) || o.OperationID == a.Scope().OperationID || o.OperationID == h.review.ApplyOperationID {
		return result, errHostInspectionPrepare
	}
	application, err := ReadApplicationHistory(o.Directory, h.review.ApplyOperationID, started)
	if err != nil || application.grant.SessionKeySHA256() != h.review.SessionKeySHA256 || application.source.host != h.source.host {
		return result, errHostInspectionPrepare
	}
	if _, err = application.originalApplicationSecretRequest(o.Profile); err != nil {
		return result, errHostInspectionPrepare
	}
	// Pin the same backup custody records the producer will independently read.
	if _, err = application.source.originalBackupConfiguration(); err != nil {
		return result, errHostInspectionPrepare
	}
	checked := c.clock().UTC()
	if checked.Before(started) || ctx.Err() != nil || !h.current(checked) || !application.source.unchanged() {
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
		Schema, ApprovalSHA256, OperationID, Profile string
		Lifecycle                                    hostoperation.ApplicationRotationLifecycle
		ReviewValidityNanoseconds                    int64
		At                                           time.Time
	}{"ApplicationRotationInspectionIntentV1", a.Scope().EnvelopeSHA256, o.OperationID, o.Profile, o.Lifecycle, int64(o.ReviewValidity), started}); err != nil {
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
	if now.Before(checked) || ctx.Err() != nil || !h.current(now) || !application.source.unchanged() {
		return result, errHostInspectionPrepare
	}
	// As for the maintenance review, the stage holds the lock for the whole
	// review and the administrator credential is issued inside it only when the
	// review reaches its host read.
	stageUntil := maintenanceEarliestDeadline(now, a.ValidUntil(), now.Add(c.evidenceTTL))
	if stageUntil.IsZero() {
		return result, rotationPrepareRefusal("stage deadline")
	}
	var credential hostInspectionCredential
	var credentialJournal *hostInspectionCredentialJournal
	// issueErr keeps the issuance failure (for example an uncertain certificate
	// request that must not be retried) for the operator.
	var issueErr error
	var preview OriginalApplicationRotationPreview
	// Every observation must be fresh when the review is written. Confirming
	// ownership after that takes about 25 seconds at live speed, nearly the
	// whole life of the host's 30-second observation.
	var reviewed time.Time
	evidence, err := control.DuringHostInspectionStage(ctx, owned.binding, a, stageUntil, func(callCtx context.Context) error {
		if !journal.unchanged() {
			return errHostInspectionPrepare
		}
		issue := func(issueCtx context.Context) (hosttransport.Request, error) {
			at := c.clock().UTC()
			until := maintenanceEarliestDeadline(at, a.ValidUntil(), at.Add(provision.HostInspectionCredentialLifetime))
			if credentialJournal != nil || until.IsZero() || !journal.unchanged() {
				return hosttransport.Request{}, errHostInspectionPrepare
			}
			j, err := prepareHostInspectionCredentialJournal(o.Directory, h, a, at, until)
			if err != nil {
				issueErr = err
				return hosttransport.Request{}, err
			}
			credentialJournal = j
			access, err := c.issueHostInspectionCredential(issueCtx, j, owned.binding)
			if err != nil {
				issueErr = err
				return hosttransport.Request{}, err
			}
			if !access.matches(h, a, c.clock().UTC()) {
				return hosttransport.Request{}, errHostInspectionPrepare
			}
			credential = access
			return access.access, nil
		}
		var readErr error
		preview, readErr = read(withFreshReads(callCtx), OriginalApplicationRotationPreviewOptions{Directory: o.Directory, Account: h.review.Account, Project: h.review.Project, ApplyOperationID: h.review.ApplyOperationID, OperationID: o.OperationID, Profile: o.Profile, Lifecycle: o.Lifecycle, ReviewValidity: o.ReviewValidity, HostAccess: issue})
		reviewed = c.clock().UTC()
		return readErr
	})
	now = c.clock().UTC()
	if issueErr != nil {
		return result, issueErr
	}
	if err != nil {
		return result, fmt.Errorf("%w: %w", rotationPrepareRefusal("review reads"), err)
	}
	if ctx.Err() != nil || credentialJournal == nil || !evidence.FreshAt(now) || !credential.matches(h, a, now) || !journal.unchanged() {
		return result, rotationPrepareRefusal("ownership or credential after the review")
	}
	if reviewed.Before(checked) || now.Before(reviewed) || !preparedApplicationRotationPreviewMatches(application, preview, reviewed) {
		return result, rotationPrepareRefusal("review contents")
	}
	review, err := hostoperation.ParseApplicationRotationReview(preview.JSON(), now)
	if err != nil || review.OperationID != o.OperationID || review.Profile != o.Profile || !sameGrowthRecord(review.Lifecycle, o.Lifecycle) || review.ValidUntil.Sub(review.CreatedAt) != o.ReviewValidity {
		return result, errHostInspectionPrepare
	}
	until := maintenanceEarliestDeadline(reviewed, a.ValidUntil(), credential.access.ExpiresAt, preview.evidenceUntil)
	releaseUntil := maintenanceEarliestDeadline(now, a.ValidUntil(), credential.access.ExpiresAt)
	if until.IsZero() || releaseUntil.IsZero() {
		return result, rotationPrepareRefusal("completion deadline")
	}
	document := preparedApplicationRotationReviewDocument{"ApplicationRotationInspectionCompletedV1", a.Scope().OperationID, a.Scope().EnvelopeSHA256, backupHash(journal.records["intent"].data), backupHash(credentialJournal.records["ready"].data), preview.JSON(), preview.EvidenceJSON(), evidence.JSON(), reviewed, until}
	if err = journal.write("completed", document); err != nil {
		return result, err
	}
	completion := &applicationRotationInspectionCompletion{history: h, application: application, approval: a, owner: owned.binding, credential: credential, journal: journal, preview: preview, data: bytes.Clone(journal.records["completed"].data), completedAt: reviewed, releaseUntil: releaseUntil}
	return c.finishApplicationRotationInspection(ctx, storage, owned.binding, owned.manager, completion)
}

func (c *ReadClient) finishApplicationRotationInspection(ctx context.Context, storage *releasedDeploymentStorage, owner *control.DeploymentOwnership, manager *control.OwnershipManager, completion *applicationRotationInspectionCompletion) (result OriginalApplicationRotationPreparationResult, err error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || storage == nil || storage.journal == nil || owner == nil || manager == nil || completion == nil || completion.owner != owner {
		return result, errHostInspectionPrepare
	}
	journal := storage.journal
	for _, kind := range []string{"deployment-terminal-intent", "deployment-terminal-result", "deployment-terminal-uncertain"} {
		if _, e := os.Lstat(journal.path(kind)); !errors.Is(e, os.ErrNotExist) {
			return result, errHostInspectionPrepare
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
		return result, errHostInspectionPrepare
	}
	result = OriginalApplicationRotationPreparationResult{InspectionOperationID: completion.approval.Scope().OperationID, Preview: completion.preview}
	if err = journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", result.InspectionOperationID, backupHash(data), c.clock().UTC()}); err != nil {
		return result, err
	}
	if _, err = completion.result(c.clock().UTC()); err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, errHostInspectionPrepare
	}
	storage.mu.Lock()
	if storage.inspectionCompletion != nil || storage.approval.Scope() != completion.approval.Scope() {
		storage.mu.Unlock()
		return result, errHostInspectionPrepare
	}
	storage.inspectionCompletion = completion
	storage.mu.Unlock()
	released, releaseErr := manager.Release(ctx)
	storage.mu.Lock()
	completion.consumed = true
	storage.mu.Unlock()
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		return result, errHostInspectionPrepare
	}
	if err = journal.write("deployment-terminal-result", struct {
		Schema, OperationID, ReleasedSHA256, CompletionSHA256 string
		Released                                              control.ProviderObjectDescriptorV1
		CompletedAt                                           time.Time
	}{"ApplicationRotationInspectionLifecycleCompletedV1", result.InspectionOperationID, released.SHA256, backupHash(data), released.Descriptor, c.clock().UTC()}); err != nil {
		return result, err
	}
	result.Released = true
	return result, nil
}
