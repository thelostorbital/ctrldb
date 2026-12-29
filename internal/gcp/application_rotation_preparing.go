// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// PrepareStandby prepares the standby credential under continuous ownership.
// Generic Exchange never dispatches this mutation. Intent is reserved once before admission reads, and
// dispatch is durable before SSH. Any ambiguous result permanently consumes the
// operation's journal; a new session cannot adopt or retry it.
func (h *ApplicationRotationHost) PrepareStandby(ctx context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte) (hostoperation.ApplicationRotationPreparationResult, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationPreparationResult{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	j, err := prepareApplicationRotationPreparing(s, owner, approval, signed, ctx)
	if err != nil {
		err = s.refuse()
		s.mu.Unlock()
		return hostoperation.ApplicationRotationPreparationResult{}, err
	}
	s.rotationPreparing = j
	s.mu.Unlock()
	var result hostoperation.ApplicationRotationCommandResult
	evidence, err := control.DuringApplicationRotationStage(ctx, owner, approval, j.command.ValidUntil, func(stageCtx context.Context) error {
		var exchangeErr error
		result, exchangeErr = h.exchange(stageCtx, j.signed, nil, false, nil, j, nil, nil)
		return exchangeErr
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationPreparationResult, error) {
		return hostoperation.ApplicationRotationPreparationResult{}, s.refuse()
	}
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, now) || !rotationSchedulingOwnerMatches(evidence, s.request, now) || !s.rotationPreparingMatches(result, j.command.IssuedAt, now) {
		return fail()
	}
	if j.writeNext("verified", struct {
		Schema, OutcomeSHA256 string
		Ownership             json.RawMessage
		RecordedAt            time.Time
	}{"ApplicationRotationPreparingVerifiedV1", backupHash(j.records["outcome"].data), evidence.JSON(), now}) != nil {
		return fail()
	}
	var receipt hostoperation.ApplicationRotationPreparationResult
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

type applicationRotationPreparingJournal struct {
	*deploymentWriteJournalFiles
	session     *applicationRotationHostState
	owner       *control.DeploymentOwnership
	approval    control.DeploymentApproval
	command     hostoperation.ApplicationRotationCommand
	signed      []byte
	grantSHA256 string
	request     []byte
	verifiedAt  time.Time
}

var applicationRotationPreparingSlots = [...]string{"intent", "dispatch", "result", "outcome", "verified"}

func prepareApplicationRotationPreparing(s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval, signed []byte, ctx context.Context) (*applicationRotationPreparingJournal, error) {
	fail := func() (*applicationRotationPreparingJournal, error) { return nil, errApplicationHistory }
	if s == nil || ctx == nil || ctx.Err() != nil || owner == nil || s.lifecycleApproval == nil || s.rotationPreparing != nil || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationCommandBytes || !s.current() || s.wire == nil {
		return fail()
	}
	signed = bytes.Clone(signed)
	now := s.clock().UTC()
	command, _, err := hostoperation.VerifyApplicationRotationCommand(signed, s.public, now)
	if err != nil || command.Kind != "prepare" || command.Payload != nil || !hostoperation.ApplicationRotationCommandMatchesReview(command.Kind, s.request.Review) || command.ValidUntil.After(s.until) || command.ValidUntil.After(s.request.ValidUntil) || !applicationRotationLifecycleApprovalMatches(s.request, approval, now) || approval.Scope() != s.lifecycleApproval.Scope() || !s.rotationAdmission.fresh(s, now) || !s.rotationAdmission.accepted || command.IssuedAt.Before(s.rotationAdmission.value.IssuedAt) || command.ValidUntil.After(s.rotationAdmission.value.ValidUntil) {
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
	grantRaw, marshalErr := json.Marshal(s.rotationAdmission.value)
	if err != nil || marshalErr != nil {
		return fail()
	}
	j := &applicationRotationPreparingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-" + command.OperationID + "-prepare", records: map[string]deploymentLockJournalFile{}}, session: s, owner: owner, approval: approval, command: command, signed: bytes.Clone(signed), grantSHA256: backupHash(grantRaw), request: bytes.Clone(raw)}
	if j.writeNext("intent", struct {
		Schema, HistorySHA256                            string
		Approval                                         json.RawMessage
		SignedRequest, SignedCommand, ControllerEvidence []byte
		IntendedAt, ValidUntil                           time.Time
	}{"ApplicationRotationPreparingIntentV1", s.history.digest, approval.JSON(), bytes.Clone(s.signed), bytes.Clone(signed), bytes.Clone(s.rotationAdmission.envelope), now, command.ValidUntil}) != nil {
		return fail()
	}
	return j, nil
}

// Reject unknown, partial, replaced or unowned journal files. Existing records
// cannot reconstruct this process-local capability, including after success.
func (j *applicationRotationPreparingJournal) check() bool {
	return j != nil && rotationWriteJournalUnchanged(j.deploymentWriteJournalFiles)
}

func rotationWriteJournalUnchanged(j *deploymentWriteJournalFiles) bool {
	if j == nil || !j.unchanged() {
		return false
	}
	dir, err := os.Open(j.directory.Path())
	if err != nil {
		return false
	}
	entries, readErr := dir.ReadDir(8193)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 8192 {
		return false
	}
	count := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), j.prefix+".") {
			continue
		}
		found := false
		for kind := range j.records {
			if entry.Name() == j.prefix+"."+kind+".json" {
				found = true
			}
		}
		if !found {
			return false
		}
		count++
	}
	return count == len(j.records)
}

func (j *applicationRotationPreparingJournal) writeNext(kind string, value any) error {
	if !j.check() || len(j.records) >= len(applicationRotationPreparingSlots) || kind != applicationRotationPreparingSlots[len(j.records)] || j.write(kind, value) != nil || !j.check() {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationPreparingJournal) matches(s *applicationRotationHostState, signed []byte, now time.Time) bool {
	return j.admissionMatches(s, now) && bytes.Equal(j.signed, signed) && now.Before(j.command.ValidUntil)
}

func (j *applicationRotationPreparingJournal) admissionMatches(s *applicationRotationHostState, now time.Time) bool {
	if j == nil || j.session != s || s == nil || s.rotationPreparing != j || s.lifecycleApproval == nil || !j.check() || !applicationRotationLifecycleApprovalMatches(s.request, j.approval, now) || j.approval.Scope() != s.lifecycleApproval.Scope() || !s.rotationAdmission.fresh(s, now) || !s.rotationAdmission.accepted {
		return false
	}
	raw, err := json.Marshal(s.rotationAdmission.value)
	requestRaw, requestErr := json.Marshal(s.request)
	return err == nil && requestErr == nil && backupHash(raw) == j.grantSHA256 && backupHash(requestRaw) == j.command.RequestSHA256
}

func (j *applicationRotationPreparingJournal) dispatch(ctx context.Context, s *applicationRotationHostState) error {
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
	}{"ApplicationRotationPreparingDispatchV1", backupHash(j.records["intent"].data), evidence.JSON(), now}) != nil || ctx.Err() != nil || !s.current() || !j.matches(s, j.signed, s.clock().UTC()) {
		return errApplicationHistory
	}
	return nil
}

func (j *applicationRotationPreparingJournal) recordResult(result hostoperation.ApplicationRotationCommandResult) error {
	return j.writeNext("result", struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}{"ApplicationRotationPreparingResultV1", result})
}

func (j *applicationRotationPreparingJournal) recordOutcome(result hostoperation.ApplicationRotationCommandResult, succeeded, ended bool, at time.Time) error {
	if len(j.records) == 2 && j.recordResult(result) != nil {
		return errApplicationHistory
	}
	return j.writeNext("outcome", struct {
		Schema, ResultSHA256            string
		ExchangeSucceeded, ContextEnded bool
		RecordedAt                      time.Time
	}{"ApplicationRotationPreparingOutcomeV1", backupHash(j.records["result"].data), succeeded, ended, at})
}

func (s *applicationRotationHostState) rotationPreparingMatches(result hostoperation.ApplicationRotationCommandResult, started, now time.Time) bool {
	if s == nil || s.lifecycleApproval == nil || s.rotationPreparing == nil || !s.rotationAdmission.fresh(s, now) || !s.rotationAdmission.accepted || result.Kind != "prepare" {
		return false
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	var receipt hostoperation.ApplicationRotationPreparationResult
	if !canonicalGrowthRecord(s.signed, &envelope) || !canonicalGrowthRecord(result.Receipt, &receipt) {
		return false
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil {
		return false
	}
	desired, err := host.RenderProvisionedAccess(s.history.configuration)
	return err == nil && result.RequestSHA256 == request.SHA256() && receipt.MatchesOriginal(request, s.history.grant, desired, s.history.receipt, started, result.CompletedAt, now)
}

// receipt validates the completed write at its acceptance time. It preserves
// evidence after request renewal without extending the original write authority.
func (j *applicationRotationPreparingJournal) receipt(s *applicationRotationHostState, now time.Time) (hostoperation.ApplicationRotationPreparationResult, error) {
	fail := func() (hostoperation.ApplicationRotationPreparationResult, error) {
		return hostoperation.ApplicationRotationPreparationResult{}, errApplicationHistory
	}
	if j == nil || s == nil || j.session != s || s.rotationPreparing != j || s.closed || s.history == nil || s.lifecycleApproval == nil || j.approval.Scope() != s.lifecycleApproval.Scope() || j.verifiedAt.IsZero() || now.Before(j.verifiedAt) || len(j.records) != len(applicationRotationPreparingSlots) || !j.check() {
		return fail()
	}
	var original hostoperation.ApplicationRotationRequest
	var recorded struct {
		Schema string
		Result hostoperation.ApplicationRotationCommandResult
	}
	var receipt hostoperation.ApplicationRotationPreparationResult
	if !canonicalGrowthRecord(j.request, &original) || !applicationRotationSameConsent(original, s.request) || !canonicalGrowthRecord(j.records["result"].data, &recorded) || recorded.Schema != "ApplicationRotationPreparingResultV1" || recorded.Result.Kind != "prepare" || !canonicalGrowthRecord(recorded.Result.Receipt, &receipt) {
		return fail()
	}
	request, err := hostoperation.ParseApplicationRotationRequest(j.request, j.verifiedAt)
	if err != nil || request.SHA256() != j.command.RequestSHA256 || recorded.Result.RequestSHA256 != request.SHA256() || !applicationRotationLifecycleApprovalMatches(original, j.approval, j.verifiedAt) {
		return fail()
	}
	access, err := host.RenderProvisionedAccess(s.history.configuration)
	if err != nil || !receipt.MatchesOriginal(request, s.history.grant, access, s.history.receipt, j.command.IssuedAt, recorded.Result.CompletedAt, j.verifiedAt) {
		return fail()
	}
	return receipt, nil
}

// Transport verifies every renewal under continuous host custody. This comparison
// additionally pins the write's consent when reading its historical result.
func applicationRotationSameConsent(previous, current hostoperation.ApplicationRotationRequest) bool {
	if previous.ApprovalSHA256 != current.ApprovalSHA256 || previous.AcquisitionSHA256 != current.AcquisitionSHA256 || current.IssuedAt.Before(previous.IssuedAt) {
		return false
	}
	before, err := json.Marshal(previous.Review)
	after, afterErr := json.Marshal(current.Review)
	return err == nil && afterErr == nil && bytes.Equal(before, after)
}
