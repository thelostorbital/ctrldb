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
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// RetireNow is the controller entry for immediate old-user retirement. Generic Exchange never
// dispatches this mutation. Intent is reserved once before admission reads, and
// dispatch is durable before SSH. Any ambiguous result permanently consumes the
// operation's journal; a new session cannot adopt or retry it.
func (h *ApplicationRotationHost) RetireNow(ctx context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte) (hostoperation.ApplicationRotationRetirementResult, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationRetirementResult{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	j, err := prepareApplicationRotationRetiring(s, owner, approval, signed, ctx)
	if err != nil {
		err = s.refuse()
		s.mu.Unlock()
		return hostoperation.ApplicationRotationRetirementResult{}, err
	}
	s.rotationRetiring = j
	s.mu.Unlock()
	var result hostoperation.ApplicationRotationCommandResult
	evidence, err := control.DuringApplicationRotationStage(ctx, owner, approval, j.command.ValidUntil, func(stageCtx context.Context) error {
		var exchangeErr error
		result, exchangeErr = h.exchange(stageCtx, j.signed, nil, false, nil, nil, nil, j)
		return exchangeErr
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationRetirementResult, error) {
		return hostoperation.ApplicationRotationRetirementResult{}, s.refuse()
	}
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, now) || !rotationSchedulingOwnerMatches(evidence, s.request, now) || !s.rotationRetiringMatches(result, j.command.IssuedAt, now) {
		return fail()
	}
	if j.writeNext("verified", struct {
		Schema, OutcomeSHA256 string
		Ownership             json.RawMessage
		RecordedAt            time.Time
	}{"ApplicationRotationRetiringVerifiedV1", backupHash(j.records["outcome"].data), evidence.JSON(), now}) != nil {
		return fail()
	}
	var receipt hostoperation.ApplicationRotationRetirementResult
	if !canonicalGrowthRecord(result.Receipt, &receipt) || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) || ctx.Err() != nil || !s.clock().UTC().Before(j.command.ValidUntil) {
		return fail()
	}
	return receipt, nil
}

type applicationRotationRetiringJournal struct {
	*deploymentWriteJournalFiles
	session        *applicationRotationHostState
	owner          *control.DeploymentOwnership
	approval       control.DeploymentApproval
	command        hostoperation.ApplicationRotationCommand
	signed         []byte
	evidenceSHA256 string
}

var applicationRotationRetiringSlots = [...]string{"intent", "dispatch", "result", "outcome", "verified"}

func prepareApplicationRotationRetiring(s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte, ctx context.Context) (*applicationRotationRetiringJournal, error) {
	fail := func() (*applicationRotationRetiringJournal, error) { return nil, errApplicationHistory }
	if s == nil || ctx == nil || ctx.Err() != nil || owner == nil || s.lifecycleApproval == nil || s.rotationRetiring != nil || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationCommandBytes || !s.current() || s.wire == nil {
		return fail()
	}
	signed = bytes.Clone(signed)
	now := s.clock().UTC()
	command, _, err := hostoperation.VerifyApplicationRotationCommand(signed, s.public, now)
	if err != nil || command.Kind != "retire-now" || command.Payload != nil || !hostoperation.ApplicationRotationCommandMatchesReview(command.Kind, s.request.Review) || command.ValidUntil.After(s.until) || command.ValidUntil.After(s.request.ValidUntil) || !applicationRotationLifecycleApprovalMatches(s.request, approval, now) || approval.Scope() != s.lifecycleApproval.Scope() || !s.retirementAdmission.fresh(s, now) || !s.retirementAdmission.accepted || command.IssuedAt.Before(s.retirementAdmission.value.IssuedAt) || command.ValidUntil.After(s.retirementAdmission.value.ValidUntil) {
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
	evidenceRaw, marshalErr := json.Marshal(s.retirementAdmission.value)
	if err != nil || marshalErr != nil {
		return fail()
	}
	j := &applicationRotationRetiringJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-" + command.OperationID + "-retire-now", records: map[string]deploymentLockJournalFile{}}, session: s, owner: owner, approval: approval, command: command, signed: bytes.Clone(signed), evidenceSHA256: backupHash(evidenceRaw)}
	if j.writeNext("intent", struct {
		Schema, HistorySHA256                  string
		Approval                               json.RawMessage
		SignedRequest, SignedCommand, Evidence []byte
		IntendedAt, ValidUntil                 time.Time
	}{"ApplicationRotationRetiringIntentV1", s.history.digest, approval.JSON(), bytes.Clone(s.signed), bytes.Clone(signed), bytes.Clone(s.retirementAdmission.envelope), now, command.ValidUntil}) != nil {
		return fail()
	}
	return j, nil
}

// Reject unknown, partial, replaced or unowned journal files. Existing records
// cannot reconstruct this process-local capability, including after success.
func (j *applicationRotationRetiringJournal) check() bool {
	return j != nil && rotationWriteJournalUnchanged(j.deploymentWriteJournalFiles)
}

func (j *applicationRotationRetiringJournal) writeNext(kind string, value any) error {
	if !j.check() || len(j.records) >= len(applicationRotationRetiringSlots) || kind != applicationRotationRetiringSlots[len(j.records)] || j.write(kind, value) != nil || !j.check() {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationRetiringJournal) matches(s *applicationRotationHostState, signed []byte, now time.Time) bool {
	if j == nil || j.session != s || s == nil || s.rotationRetiring != j || s.lifecycleApproval == nil || !bytes.Equal(j.signed, signed) || !j.check() || !applicationRotationLifecycleApprovalMatches(s.request, j.approval, now) || j.approval.Scope() != s.lifecycleApproval.Scope() || !now.Before(j.command.ValidUntil) || !s.retirementAdmission.fresh(s, now) || !s.retirementAdmission.accepted {
		return false
	}
	raw, err := json.Marshal(s.retirementAdmission.value)
	requestRaw, requestErr := json.Marshal(s.request)
	return err == nil && requestErr == nil && backupHash(raw) == j.evidenceSHA256 && backupHash(requestRaw) == j.command.RequestSHA256
}

func (j *applicationRotationRetiringJournal) dispatch(ctx context.Context, s *applicationRotationHostState) error {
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
	}{"ApplicationRotationRetiringDispatchV1", backupHash(j.records["intent"].data), evidence.JSON(), now}) != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationRetiringJournal) recordResult(result hostoperation.ApplicationRotationCommandResult) error {
	return j.writeNext("result", struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}{"ApplicationRotationRetiringResultV1", result})
}

func (j *applicationRotationRetiringJournal) recordOutcome(result hostoperation.ApplicationRotationCommandResult, succeeded, ended bool, at time.Time) error {
	if len(j.records) == 2 && j.recordResult(result) != nil {
		return errApplicationHistory
	}
	return j.writeNext("outcome", struct {
		Schema, ResultSHA256            string
		ExchangeSucceeded, ContextEnded bool
		RecordedAt                      time.Time
	}{"ApplicationRotationRetiringOutcomeV1", backupHash(j.records["result"].data), succeeded, ended, at})
}

func (s *applicationRotationHostState) rotationRetiringMatches(result hostoperation.ApplicationRotationCommandResult, started, now time.Time) bool {
	if s == nil || s.lifecycleApproval == nil || s.rotationRetiring == nil || !s.retirementAdmission.fresh(s, now) || !s.retirementAdmission.accepted || result.Kind != "retire-now" {
		return false
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	var receipt hostoperation.ApplicationRotationRetirementResult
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
	if err != nil {
		return false
	}
	storage, err := host.RenderProvisionedPBMStorage(s.history.configuration)
	return err == nil && result.RequestSHA256 == request.SHA256() && receipt.MatchesOriginal(request, s.history.grant, desired, s.history.receipt, *s.recovery, storage, s.retirementAdmission.value, report, started, result.CompletedAt, now)
}

// Immediate retirement must come from this process's completed owned journal.
// Its write deadline is evaluated historically, while current owner and recovery
// admission remain separate requirements of the subsequent secret step.
func applicationRotationImmediateRetirement(s *applicationRotationHostState, now time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errApplicationSecretDisable }
	if s == nil || s.rotationRetiring == nil {
		return fail()
	}
	j := s.rotationRetiring
	if j.session != s || len(j.records) != len(applicationRotationRetiringSlots) || !j.check() {
		return fail()
	}
	var verified struct {
		Schema, OutcomeSHA256 string
		Ownership             json.RawMessage
		RecordedAt            time.Time
	}
	var outcome struct {
		Schema, ResultSHA256            string
		ExchangeSucceeded, ContextEnded bool
		RecordedAt                      time.Time
	}
	var result struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}
	if !canonicalGrowthRecord(j.records["verified"].data, &verified) || verified.Schema != "ApplicationRotationRetiringVerifiedV1" || verified.OutcomeSHA256 != backupHash(j.records["outcome"].data) || !iamValidUTC(verified.RecordedAt) || now.Before(verified.RecordedAt) || !canonicalGrowthRecord(j.records["outcome"].data, &outcome) || outcome.Schema != "ApplicationRotationRetiringOutcomeV1" || !outcome.ExchangeSucceeded || outcome.ContextEnded || outcome.ResultSHA256 != backupHash(j.records["result"].data) || !iamValidUTC(outcome.RecordedAt) || outcome.RecordedAt.After(verified.RecordedAt) || !canonicalGrowthRecord(j.records["result"].data, &result) || result.Schema != "ApplicationRotationRetiringResultV1" || result.Result.CompletedAt.After(outcome.RecordedAt) || !j.matches(s, j.signed, verified.RecordedAt) || !s.rotationRetiringMatches(result.Result, j.command.IssuedAt, verified.RecordedAt) {
		return fail()
	}
	return bytes.Clone(j.records["verified"].data), nil
}
