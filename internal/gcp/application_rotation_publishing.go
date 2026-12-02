// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// PublishPrepared publishes the retained, verified standby credential once.
// Generic Exchange never dispatches this mutation. Intent is reserved once before admission reads, and
// dispatch is durable before SSH. Any ambiguous result permanently consumes the
// operation's journal; a new session cannot adopt or retry it.
func (h *ApplicationRotationHost) PublishPrepared(ctx context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte) (hostoperation.ApplicationRotationPublicationResult, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationPublicationResult{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	j, err := prepareApplicationRotationPublishing(s, owner, approval, signed, ctx)
	if err != nil {
		err = s.refuse()
		s.mu.Unlock()
		return hostoperation.ApplicationRotationPublicationResult{}, err
	}
	s.rotationPublishing = j
	s.mu.Unlock()
	var result hostoperation.ApplicationRotationCommandResult
	evidence, err := control.DuringApplicationRotationStage(ctx, owner, approval, j.command.ValidUntil, func(stageCtx context.Context) error {
		var exchangeErr error
		result, exchangeErr = h.exchange(stageCtx, j.signed, nil, false, nil, nil, j, nil)
		return exchangeErr
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationPublicationResult, error) {
		return hostoperation.ApplicationRotationPublicationResult{}, s.refuse()
	}
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, now) || !rotationSchedulingOwnerMatches(evidence, s.request, now) || !s.rotationPublishingMatches(result, j.command.IssuedAt, now) {
		return fail()
	}
	if j.writeNext("verified", struct {
		Schema, OutcomeSHA256 string
		Ownership             json.RawMessage
		RecordedAt            time.Time
	}{"ApplicationRotationPublishingVerifiedV1", backupHash(j.records["outcome"].data), evidence.JSON(), now}) != nil {
		return fail()
	}
	var receipt hostoperation.ApplicationRotationPublicationResult
	if !canonicalGrowthRecord(result.Receipt, &receipt) || !s.current() {
		return fail()
	}
	now = s.clock().UTC()
	if !j.matches(s, j.signed, now) {
		return fail()
	}
	j.verifiedAt = now
	return receipt, nil
}

type applicationRotationPublishingJournal struct {
	*deploymentWriteJournalFiles
	session     *applicationRotationHostState
	owner       *control.DeploymentOwnership
	approval    control.DeploymentApproval
	command     hostoperation.ApplicationRotationCommand
	signed      []byte
	preparing   *applicationRotationPreparingJournal
	preparation []byte
	previous    hostoperation.EscrowVersionWrite
	request     []byte
	verifiedAt  time.Time
}

var applicationRotationPublishingSlots = [...]string{"intent", "dispatch", "result", "outcome", "verified"}

func prepareApplicationRotationPublishing(s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte, ctx context.Context) (*applicationRotationPublishingJournal, error) {
	fail := func() (*applicationRotationPublishingJournal, error) { return nil, errApplicationHistory }
	if s == nil || ctx == nil || ctx.Err() != nil || owner == nil || s.lifecycleApproval == nil || s.rotationPublishing != nil || s.rotationPreparing == nil || owner != s.rotationPreparing.owner || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationCommandBytes || !s.current() || s.wire == nil {
		return fail()
	}
	signed = bytes.Clone(signed)
	now := s.clock().UTC()
	preparation, err := s.rotationPreparing.receipt(s, now)
	if err != nil || !s.rotationPreparing.admissionMatches(s, now) {
		return fail()
	}
	preparationRaw, err := json.Marshal(preparation)
	if err != nil {
		return fail()
	}
	command, _, err := hostoperation.VerifyApplicationRotationCommand(signed, s.public, now)
	if err != nil || command.Kind != "publish" || command.Payload != nil || !hostoperation.ApplicationRotationCommandMatchesReview(command.Kind, s.request.Review) || command.ValidUntil.After(s.until) || command.ValidUntil.After(s.request.ValidUntil) || !applicationRotationLifecycleApprovalMatches(s.request, approval, now) || approval.Scope() != s.lifecycleApproval.Scope() || !s.rotationAdmission.fresh(s, now) || !s.rotationAdmission.accepted || command.IssuedAt.Before(s.rotationPreparing.verifiedAt) || command.ValidUntil.After(s.rotationAdmission.value.ValidUntil) {
		return fail()
	}
	raw, err := json.Marshal(s.request)
	if err != nil || command.RequestSHA256 != backupHash(raw) || command.OperationID != s.request.Review.OperationID {
		return fail()
	}
	directory := s.history.source.directory
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	j := &applicationRotationPublishingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-" + command.OperationID + "-publish", records: map[string]deploymentLockJournalFile{}}, session: s, owner: owner, approval: approval, command: command, signed: bytes.Clone(signed), preparing: s.rotationPreparing, preparation: bytes.Clone(preparationRaw), previous: s.rotationAdmission.value.EnabledVersion, request: bytes.Clone(raw)}
	if j.writeNext("intent", struct {
		Schema, HistorySHA256, PreparationVerifiedSHA256 string
		Approval                                         json.RawMessage
		SignedRequest, SignedCommand, Preparation        []byte
		PreviousVersion                                  hostoperation.EscrowVersionWrite
		IntendedAt, ValidUntil                           time.Time
	}{"ApplicationRotationPublishingIntentV1", s.history.digest, backupHash(j.preparing.records["verified"].data), approval.JSON(), bytes.Clone(s.signed), bytes.Clone(signed), bytes.Clone(preparationRaw), j.previous, now, command.ValidUntil}) != nil {
		return fail()
	}
	return j, nil
}

// Reject unknown, partial, replaced or unowned journal files. Existing records
// cannot reconstruct this process-local capability, including after success.
func (j *applicationRotationPublishingJournal) check() bool {
	return j != nil && rotationWriteJournalUnchanged(j.deploymentWriteJournalFiles)
}

func (j *applicationRotationPublishingJournal) writeNext(kind string, value any) error {
	if !j.check() || len(j.records) >= len(applicationRotationPublishingSlots) || kind != applicationRotationPublishingSlots[len(j.records)] || j.write(kind, value) != nil || !j.check() {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationPublishingJournal) matches(s *applicationRotationHostState, signed []byte, now time.Time) bool {
	return j.admissionMatches(s, now) && bytes.Equal(j.signed, signed) && now.Before(j.command.ValidUntil)
}

func (j *applicationRotationPublishingJournal) admissionMatches(s *applicationRotationHostState, now time.Time) bool {
	if j == nil || s == nil || j.session != s || s.rotationPublishing != j || j.preparing == nil || s.rotationPreparing != j.preparing || !j.check() || s.lifecycleApproval == nil || !applicationRotationLifecycleApprovalMatches(s.request, j.approval, now) || j.approval.Scope() != s.lifecycleApproval.Scope() || !j.preparing.admissionMatches(s, now) {
		return false
	}
	preparation, err := j.preparing.receipt(s, now)
	if err != nil {
		return false
	}
	raw, err := json.Marshal(preparation)
	request, requestErr := json.Marshal(s.request)
	return err == nil && requestErr == nil && bytes.Equal(raw, j.preparation) && bytes.Equal(request, j.request) && s.rotationAdmission.value.EnabledVersion == j.previous
}

func (j *applicationRotationPublishingJournal) dispatch(ctx context.Context, s *applicationRotationHostState) error {
	if ctx.Err() != nil || !j.matches(s, j.signed, s.clock().UTC()) || len(j.records) != 1 {
		return errApplicationHistory
	}
	evidence, err := j.owner.Observe(ctx)
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || !rotationSchedulingOwnerMatches(evidence, s.request, now) || !s.current() || !j.matches(s, j.signed, now) {
		return errApplicationHistory
	}
	if j.writeNext("dispatch", struct {
		Schema, IntentSHA256 string
		Ownership            json.RawMessage
		DispatchedAt         time.Time
	}{"ApplicationRotationPublishingDispatchV1", backupHash(j.records["intent"].data), evidence.JSON(), now}) != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationPublishingJournal) recordResult(result hostoperation.ApplicationRotationCommandResult) error {
	return j.writeNext("result", struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}{"ApplicationRotationPublishingResultV1", result})
}

func (j *applicationRotationPublishingJournal) recordOutcome(result hostoperation.ApplicationRotationCommandResult, succeeded, ended bool, at time.Time) error {
	if len(j.records) == 2 && j.recordResult(result) != nil {
		return errApplicationHistory
	}
	return j.writeNext("outcome", struct {
		Schema, ResultSHA256            string
		ExchangeSucceeded, ContextEnded bool
		RecordedAt                      time.Time
	}{"ApplicationRotationPublishingOutcomeV1", backupHash(j.records["result"].data), succeeded, ended, at})
}

func (s *applicationRotationHostState) rotationPublishingMatches(result hostoperation.ApplicationRotationCommandResult, started, now time.Time) bool {
	if s == nil || s.rotationPublishing == nil || result.Kind != "publish" || !s.rotationPublishing.admissionMatches(s, now) {
		return false
	}
	j := s.rotationPublishing
	var preparation hostoperation.ApplicationRotationPreparationResult
	var receipt hostoperation.ApplicationRotationPublicationResult
	if !canonicalGrowthRecord(j.preparation, &preparation) || !canonicalGrowthRecord(result.Receipt, &receipt) {
		return false
	}
	request, err := hostoperation.ParseApplicationRotationRequest(j.request, now)
	return err == nil && result.RequestSHA256 == request.SHA256() && receipt.MatchesPreparation(request, preparation, j.previous, started, result.CompletedAt, now)
}

// receipt is read evidence only. A completed journal never recreates write
// authority, even while its original request and admission are still fresh.
func (j *applicationRotationPublishingJournal) receipt(s *applicationRotationHostState, now time.Time) (hostoperation.ApplicationRotationPublicationResult, error) {
	fail := func() (hostoperation.ApplicationRotationPublicationResult, error) {
		return hostoperation.ApplicationRotationPublicationResult{}, errApplicationHistory
	}
	if j == nil || s == nil || j.session != s || s.rotationPublishing != j || j.preparing == nil || s.rotationPreparing != j.preparing || s.closed || s.lifecycleApproval == nil || j.approval.Scope() != s.lifecycleApproval.Scope() || j.verifiedAt.IsZero() || now.Before(j.verifiedAt) || len(j.records) != len(applicationRotationPublishingSlots) || !j.check() || !bytes.Equal(j.request, j.preparing.request) {
		return fail()
	}
	preparation, err := j.preparing.receipt(s, now)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(preparation)
	if err != nil || !bytes.Equal(raw, j.preparation) {
		return fail()
	}
	var original hostoperation.ApplicationRotationRequest
	var recorded struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}
	var receipt hostoperation.ApplicationRotationPublicationResult
	if !canonicalGrowthRecord(j.request, &original) || !applicationRotationSameConsent(original, s.request) || !canonicalGrowthRecord(j.records["result"].data, &recorded) || recorded.Schema != "ApplicationRotationPublishingResultV1" || recorded.Result.Kind != "publish" || !canonicalGrowthRecord(recorded.Result.Receipt, &receipt) {
		return fail()
	}
	request, err := hostoperation.ParseApplicationRotationRequest(j.request, j.verifiedAt)
	if err != nil || request.SHA256() != j.command.RequestSHA256 || recorded.Result.RequestSHA256 != request.SHA256() || !applicationRotationLifecycleApprovalMatches(original, j.approval, j.verifiedAt) || !receipt.MatchesPreparation(request, preparation, j.previous, j.command.IssuedAt, recorded.Result.CompletedAt, j.verifiedAt) {
		return fail()
	}
	return receipt, nil
}

func (s *applicationRotationHostState) rotationWritesAllowReads(now time.Time) bool {
	if s.rotationPreparing == nil && s.rotationPublishing == nil {
		return true
	}
	_, err := s.rotationPublishing.receipt(s, now)
	return err == nil
}

func (s *applicationRotationHostState) publicationMatchesOwnedWrite(observation hostoperation.ApplicationRotationPublicationObservation, now time.Time) bool {
	if s.rotationPreparing == nil && s.rotationPublishing == nil {
		return true
	}
	receipt, err := s.rotationPublishing.receipt(s, now)
	return err == nil && observation.PublicationSHA256 == receipt.PublicationSHA256 && observation.PreviousVersion == receipt.PreviousVersion && observation.PublishedVersion == receipt.PublishedVersion
}
