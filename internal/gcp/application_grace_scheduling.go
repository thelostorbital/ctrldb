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
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func applicationRotationLifecycleApprovalMatches(request hostoperation.ApplicationRotationRequest, approval control.DeploymentApproval, now time.Time) bool {
	if !approval.ValidAt(now) || approval.Scope().EnvelopeSHA256 != request.ApprovalSHA256 {
		return false
	}
	review, err := approval.ReviewedApplicationRotation()
	raw, marshalErr := json.Marshal(request.Review)
	expected, expectedErr := json.Marshal(review)
	return err == nil && marshalErr == nil && expectedErr == nil && bytes.Equal(raw, expected) && bytes.Equal(raw, approval.PlanJSON())
}

// ScheduleGrace is the sole controller scheduling entry. Generic Exchange never
// dispatches this mutation. Intent is reserved once before admission reads, and
// dispatch is durable before SSH. Any ambiguous result permanently consumes the
// operation's journal; a new session cannot adopt or retry it.
func (h *ApplicationRotationHost) ScheduleGrace(ctx context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte) (hostoperation.ApplicationGraceSchedulingResult, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationGraceSchedulingResult{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	j, err := prepareApplicationGraceScheduling(s, owner, approval, signed, ctx)
	if err != nil {
		err = s.refuse()
		s.mu.Unlock()
		return hostoperation.ApplicationGraceSchedulingResult{}, err
	}
	s.graceScheduling = j
	s.mu.Unlock()
	var result hostoperation.ApplicationRotationCommandResult
	evidence, err := control.DuringApplicationRotationStage(ctx, owner, approval, j.command.ValidUntil, func(stageCtx context.Context) error {
		var exchangeErr error
		result, exchangeErr = h.exchange(stageCtx, j.signed, nil, false, j, nil, nil, nil)
		return exchangeErr
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationGraceSchedulingResult, error) {
		return hostoperation.ApplicationGraceSchedulingResult{}, s.refuse()
	}
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, now) || !rotationSchedulingOwnerMatches(evidence, s.request, now) || !s.graceSchedulingMatches(result, j.command.IssuedAt, now) {
		return fail()
	}
	if j.writeNext("verified", struct {
		Schema, OutcomeSHA256 string
		Ownership             json.RawMessage
		RecordedAt            time.Time
	}{"ApplicationGraceSchedulingVerifiedV1", backupHash(j.records["outcome"].data), evidence.JSON(), now}) != nil {
		return fail()
	}
	var receipt hostoperation.ApplicationGraceSchedulingResult
	if !canonicalGrowthRecord(result.Receipt, &receipt) || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) {
		return fail()
	}
	return receipt, nil
}

type applicationGraceSchedulingJournal struct {
	*deploymentWriteJournalFiles
	session     *applicationRotationHostState
	owner       *control.DeploymentOwnership
	approval    control.DeploymentApproval
	command     hostoperation.ApplicationRotationCommand
	signed      []byte
	grantSHA256 string
}

var applicationGraceSchedulingSlots = [...]string{"intent", "dispatch", "result", "outcome", "verified"}

func prepareApplicationGraceScheduling(s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte, ctx context.Context) (*applicationGraceSchedulingJournal, error) {
	fail := func() (*applicationGraceSchedulingJournal, error) { return nil, errApplicationHistory }
	if s == nil || ctx == nil || ctx.Err() != nil || owner == nil || s.lifecycleApproval == nil || s.graceScheduling != nil || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationCommandBytes || !s.current() || s.wire == nil {
		return fail()
	}
	signed = bytes.Clone(signed)
	now := s.clock().UTC()
	command, _, err := hostoperation.VerifyApplicationRotationCommand(signed, s.public, now)
	if err != nil || command.Kind != "schedule-grace" || command.Payload != nil || !hostoperation.ApplicationRotationCommandMatchesReview(command.Kind, s.request.Review) || command.ValidUntil.After(s.until) || command.ValidUntil.After(s.request.ValidUntil) || !applicationRotationLifecycleApprovalMatches(s.request, approval, now) || approval.Scope() != s.lifecycleApproval.Scope() || !s.graceAdmission.fresh(s, now) || !s.graceAdmission.accepted || !s.graceAdmission.retirementAccepted || command.IssuedAt.Before(s.graceAdmission.value.IssuedAt) || command.ValidUntil.After(s.graceAdmission.value.ScheduleBefore) {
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
	grantRaw, marshalErr := json.Marshal(s.graceAdmission.value)
	if err != nil || marshalErr != nil {
		return fail()
	}
	j := &applicationGraceSchedulingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-" + command.OperationID + "-grace-schedule", records: map[string]deploymentLockJournalFile{}}, session: s, owner: owner, approval: approval, command: command, signed: bytes.Clone(signed), grantSHA256: backupHash(grantRaw)}
	if j.writeNext("intent", struct {
		Schema, HistorySHA256                    string
		Approval                                 json.RawMessage
		SignedRequest, SignedCommand, Delegation []byte
		IntendedAt, ValidUntil                   time.Time
	}{"ApplicationGraceSchedulingIntentV1", s.history.digest, approval.JSON(), bytes.Clone(s.signed), bytes.Clone(signed), bytes.Clone(s.graceAdmission.envelope), now, command.ValidUntil}) != nil {
		return fail()
	}
	return j, nil
}

// Reject unknown, partial, replaced or unowned journal files. Existing records
// cannot reconstruct this process-local capability, including after success.
func (j *applicationGraceSchedulingJournal) check() bool {
	return j != nil && rotationWriteJournalUnchanged(j.deploymentWriteJournalFiles)
}

func (j *applicationGraceSchedulingJournal) writeNext(kind string, value any) error {
	if !j.check() || len(j.records) >= len(applicationGraceSchedulingSlots) || kind != applicationGraceSchedulingSlots[len(j.records)] || j.write(kind, value) != nil || !j.check() {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationGraceSchedulingJournal) matches(s *applicationRotationHostState, signed []byte, now time.Time) bool {
	if j == nil || j.session != s || s == nil || s.graceScheduling != j || s.lifecycleApproval == nil || !bytes.Equal(j.signed, signed) || !j.check() || !applicationRotationLifecycleApprovalMatches(s.request, j.approval, now) || j.approval.Scope() != s.lifecycleApproval.Scope() || !now.Before(j.command.ValidUntil) || !s.graceAdmission.fresh(s, now) || !s.graceAdmission.accepted || !s.graceAdmission.retirementAccepted {
		return false
	}
	raw, err := json.Marshal(s.graceAdmission.value)
	requestRaw, requestErr := json.Marshal(s.request)
	return err == nil && requestErr == nil && backupHash(raw) == j.grantSHA256 && backupHash(requestRaw) == j.command.RequestSHA256
}

func rotationSchedulingOwnerMatches(e control.OwnershipEvidence, request hostoperation.ApplicationRotationRequest, now time.Time) bool {
	if !e.FreshAt(now) {
		return false
	}
	raw, err := json.Marshal(e.Record())
	if err != nil {
		return false
	}
	held, err := hostlock.ParseHeld(raw, request.Review.Observation.Resources.Project, request.Review.Environment, now)
	return err == nil && held.AcquisitionSHA256() == request.AcquisitionSHA256
}

func (j *applicationGraceSchedulingJournal) dispatch(ctx context.Context, s *applicationRotationHostState) error {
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
	}{"ApplicationGraceSchedulingDispatchV1", backupHash(j.records["intent"].data), evidence.JSON(), now}) != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationGraceSchedulingJournal) recordResult(result hostoperation.ApplicationRotationCommandResult) error {
	return j.writeNext("result", struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}{"ApplicationGraceSchedulingResultV1", result})
}

func (j *applicationGraceSchedulingJournal) recordOutcome(result hostoperation.ApplicationRotationCommandResult, succeeded, ended bool, at time.Time) error {
	if len(j.records) == 2 && j.recordResult(result) != nil {
		return errApplicationHistory
	}
	return j.writeNext("outcome", struct {
		Schema, ResultSHA256            string
		ExchangeSucceeded, ContextEnded bool
		RecordedAt                      time.Time
	}{"ApplicationGraceSchedulingOutcomeV1", backupHash(j.records["result"].data), succeeded, ended, at})
}

func (s *applicationRotationHostState) graceSchedulingMatches(result hostoperation.ApplicationRotationCommandResult, started, now time.Time) bool {
	if s == nil || s.lifecycleApproval == nil || s.graceScheduling == nil || !s.graceAdmission.fresh(s, now) || !s.graceAdmission.accepted || !s.graceAdmission.retirementAccepted || result.Kind != "schedule-grace" {
		return false
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	var receipt hostoperation.ApplicationGraceSchedulingResult
	if !canonicalGrowthRecord(s.signed, &envelope) || !canonicalGrowthRecord(result.Receipt, &receipt) {
		return false
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil {
		return false
	}
	report, err := s.retainedHandover(now)
	if err != nil {
		return false
	}
	desired, err := host.RenderProvisionedAccess(s.history.configuration)
	return err == nil && result.RequestSHA256 == request.SHA256() && receipt.MatchesOriginal(request, s.graceAdmission.value, desired, s.history.receipt, report, started, result.CompletedAt, now)
}
