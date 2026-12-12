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

// A verified controller retirement journal supplies historical native retirement
// evidence. Its old dispatch deadline is checked at verification, never extended
// or reused as current authority. Current ownership, request, recovery and host
// access remain separate requirements. Both immediate retirement and grace
// scheduling require their own independently verified owned controller journal.
func applicationRotationSecretRetirement(s *applicationRotationHostState, now time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errApplicationSecretDisable }
	if s == nil || s.closed || s.lifecycleApproval == nil || !applicationRotationLifecycleApprovalMatches(s.request, *s.lifecycleApproval, now) || s.recovery == nil || !now.Before(s.recovery.ValidUntil) || s.request.Review.Lifecycle == nil {
		return fail()
	}
	if s.request.Review.Lifecycle.RetirementMode == "lock-now" {
		return applicationRotationImmediateRetirement(s, now)
	}
	if s.request.Review.Lifecycle.RetirementMode != "after-grace" || s.graceScheduling == nil {
		return fail()
	}
	j := s.graceScheduling
	if j.session != s || len(j.records) != len(applicationGraceSchedulingSlots) || !j.check() {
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
	if !canonicalGrowthRecord(j.records["verified"].data, &verified) || verified.Schema != "ApplicationGraceSchedulingVerifiedV1" || verified.OutcomeSHA256 != backupHash(j.records["outcome"].data) || !iamValidUTC(verified.RecordedAt) || now.Before(verified.RecordedAt) || !canonicalGrowthRecord(j.records["outcome"].data, &outcome) || outcome.Schema != "ApplicationGraceSchedulingOutcomeV1" || !outcome.ExchangeSucceeded || outcome.ContextEnded || outcome.ResultSHA256 != backupHash(j.records["result"].data) || !iamValidUTC(outcome.RecordedAt) || outcome.RecordedAt.After(verified.RecordedAt) || !canonicalGrowthRecord(j.records["result"].data, &result) || result.Schema != "ApplicationGraceSchedulingResultV1" || result.Result.CompletedAt.After(outcome.RecordedAt) || !j.matches(s, j.signed, verified.RecordedAt) || !s.graceSchedulingMatches(result.Result, j.command.IssuedAt, verified.RecordedAt) {
		return fail()
	}
	return bytes.Clone(j.records["verified"].data), nil
}

type applicationRotationSecretDisableJournal struct {
	*deploymentWriteJournalFiles
	session                   *applicationRotationHostState
	owner                     *control.DeploymentOwnership
	approval                  control.DeploymentApproval
	request                   ApplicationSecretStateRequest
	requestSHA, retirementSHA string
	secretRequestSHA          string
	previous                  string
	started, until            time.Time
	consumed                  bool
	completedAt               time.Time
	completionSHA             string
}

var applicationRotationSecretDisableSlots = [...]string{"intent", "admission", "dispatch", "result", "verified"}

func (j *applicationRotationSecretDisableJournal) check() bool {
	return j != nil && rotationWriteJournalUnchanged(j.deploymentWriteJournalFiles)
}
func (j *applicationRotationSecretDisableJournal) writeNext(kind string, v any) error {
	if !j.check() || len(j.records) >= len(applicationRotationSecretDisableSlots) || kind != applicationRotationSecretDisableSlots[len(j.records)] || j.write(kind, v) != nil || !j.check() {
		return errApplicationSecretDisable
	}
	return nil
}
func applicationRotationSecretRequestSHA(r ApplicationSecretStateRequest) string {
	raw, err := json.Marshal(struct {
		ConfigurationSHA256 string
		Request             ApplicationSecretStateRequest
	}{r.Configuration.Revision(), r})
	if err != nil || r.Configuration.Revision() == "" {
		return ""
	}
	return backupHash(raw)
}

func (j *applicationRotationSecretDisableJournal) matches(s *applicationRotationHostState, now time.Time) bool {
	if j == nil || s == nil || j.session != s || s.secretDisabling != j || j.secretRequestSHA == "" || applicationRotationSecretRequestSHA(j.request) != j.secretRequestSHA || !j.check() || applicationRotationSecretRetirementOwner(s) == nil || j.owner != applicationRotationSecretRetirementOwner(s) || s.lifecycleApproval == nil || !bytes.Equal(j.approval.JSON(), s.lifecycleApproval.JSON()) || !applicationRotationLifecycleApprovalMatches(s.request, j.approval, now) || now.Before(j.started) || !now.Before(j.until) {
		return false
	}
	request, err := json.Marshal(s.request)
	retirement, retireErr := applicationRotationSecretRetirement(s, now)
	return err == nil && retireErr == nil && backupHash(request) == j.requestSHA && backupHash(retirement) == j.retirementSHA
}

func prepareApplicationRotationSecretDisabling(ctx context.Context, s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval) (*applicationRotationSecretDisableJournal, error) {
	fail := func() (*applicationRotationSecretDisableJournal, error) { return nil, errApplicationSecretDisable }
	if ctx == nil || ctx.Err() != nil || s == nil || s.clock == nil || s.ctx == nil || s.history == nil || s.history.source == nil || owner == nil || s.secretDisabling != nil || !s.current() || s.wire == nil || applicationRotationSecretRetirementOwner(s) == nil || owner != applicationRotationSecretRetirementOwner(s) || s.lifecycleApproval == nil || !bytes.Equal(approval.JSON(), s.lifecycleApproval.JSON()) {
		return fail()
	}
	now := s.clock().UTC()
	retirement, err := applicationRotationSecretRetirement(s, now)
	report, reportErr := s.retainedHandover(now)
	if err != nil || reportErr != nil || report.Second == nil {
		return fail()
	}
	// Only this session's authenticated handover supplies publication identity.
	record := applicationPublishedSecretRecord{Schema: "ApplicationPublishedSecretV1", HistorySHA256: s.history.SHA256(), Profile: s.request.Review.Profile, RequestSHA256: report.Second.RequestSHA256, PublicationSHA256: report.Second.PublicationSHA256, PreviousVersion: report.Second.PreviousVersion, PublishedVersion: report.Second.PublishedVersion, AcceptedAt: report.ObservedAt, HistoricalOnly: true}
	raw, err := json.Marshal(record)
	if err != nil {
		return fail()
	}
	claim := ApplicationPublishedSecret{data: raw, digest: backupHash(raw)}
	request, err := claim.secretRequest(s.history, now)
	if err != nil || len(request.EnabledVersions) != 2 {
		return fail()
	}
	_, old, ok := escrowVersionIdentity(record.PreviousVersion.Version, request.Original.Name, s.history.source.number)
	if !ok || old == request.LatestVersion {
		return fail()
	}
	until := s.until
	for _, bound := range []time.Time{s.request.ValidUntil, approval.ValidUntil(), s.recovery.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) {
		return fail()
	}
	directory := s.history.source.directory
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	requestRaw, marshalErr := json.Marshal(s.request)
	if err != nil || marshalErr != nil {
		return fail()
	}
	j := &applicationRotationSecretDisableJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-" + approval.Scope().OperationID + "-secret-disable", records: map[string]deploymentLockJournalFile{}}, session: s, owner: owner, approval: approval, request: request, secretRequestSHA: applicationRotationSecretRequestSHA(request), requestSHA: backupHash(requestRaw), retirementSHA: backupHash(retirement), previous: old, started: now, until: until}
	if j.writeNext("intent", struct {
		Schema, HistorySHA256, RequestSHA256, RetirementSHA256, PreviousVersion, PublishedVersion string
		Approval                                                                                  json.RawMessage
		IntendedAt, ValidUntil                                                                    time.Time
	}{"ApplicationRotationSecretDisableIntentV1", s.history.digest, j.requestSHA, j.retirementSHA, old, request.LatestVersion, approval.JSON(), now, until}) != nil {
		return fail()
	}
	return j, nil
}

type applicationRotationSecretDisableCalls struct {
	snapshot func(context.Context, ApplicationSecretStateRequest, string, string) (applicationRotationSecretSnapshot, error)
	disable  func(context.Context, sdkApplicationSecretDisableTarget) ([]byte, error)
}

// issue runs with the host-session mutex held. The operation is consumed before
// admission. All effects remain inside continuous ownership, and no failure can
// retry a dispatch or reconstruct this journal from its files.
func (j *applicationRotationSecretDisableJournal) issue(ctx context.Context, call applicationRotationSecretDisableCalls) (applicationRotationSecretSnapshot, error) {
	fail := func() (applicationRotationSecretSnapshot, error) {
		return applicationRotationSecretSnapshot{}, errApplicationSecretDisable
	}
	if j == nil || j.consumed {
		return fail()
	}
	j.consumed = true
	s := j.session
	if ctx == nil || ctx.Err() != nil || call.snapshot == nil || call.disable == nil || s == nil || !s.current() || !j.matches(s, s.clock().UTC()) {
		return fail()
	}
	var after applicationRotationSecretSnapshot
	_, stageErr := control.DuringApplicationRotationStage(ctx, j.owner, j.approval, j.until, func(stageCtx context.Context) error {
		until, last := j.until, s.clock().UTC()
		current := func() bool {
			if stageCtx.Err() != nil || !s.current() {
				return false
			}
			now := s.clock().UTC()
			ok := !now.Before(last) && now.Before(until) && j.matches(s, now)
			last = now
			return ok
		}
		before, err := call.snapshot(withFreshReads(stageCtx), j.request, j.previous, "ENABLED")
		if err != nil || !current() || before.record.ObservedAt.Before(j.started) || before.record.Account != j.approval.Scope().Account || before.record.ProjectNumber != s.history.source.number || before.record.PreviousVersion != j.previous || before.record.PreviousState != "ENABLED" || !before.fresh(last) {
			return errApplicationSecretDisable
		}
		if before.record.ValidUntil.Before(until) {
			until = before.record.ValidUntil
		}
		target, err := before.disableTarget(j.request, last)
		if err != nil || !current() {
			return errApplicationSecretDisable
		}
		var previous escrowVersionWire
		for _, row := range before.record.Versions {
			if row.Name == j.previous {
				previous = row
			}
		}
		if j.writeNext("admission", struct {
			Schema                 string
			Target                 sdkApplicationSecretDisableTarget
			Snapshot               json.RawMessage
			AdmittedAt, ValidUntil time.Time
		}{"ApplicationRotationSecretDisableAdmissionV1", target, before.data, last, until}) != nil {
			return errApplicationSecretDisable
		}
		ownership, err := j.owner.Observe(stageCtx)
		if err != nil || !current() || !rotationSchedulingOwnerMatches(ownership, s.request, last) || !before.fresh(last) {
			return errApplicationSecretDisable
		}
		if j.writeNext("dispatch", struct {
			Schema, IntentSHA256, AdmissionSHA256 string
			Ownership                             json.RawMessage
			DispatchedAt                          time.Time
		}{"ApplicationRotationSecretDisableDispatchV1", backupHash(j.records["intent"].data), backupHash(j.records["admission"].data), ownership.JSON(), last}) != nil || !current() || !before.fresh(last) {
			return errApplicationSecretDisable
		}
		dispatched := last
		bounded, cancel := context.WithTimeout(stageCtx, until.Sub(dispatched))
		raw, writeErr := call.disable(bounded, target)
		ended := bounded.Err() != nil
		cancel()
		received := s.clock().UTC()
		if j.writeNext("result", struct {
			Schema                           string
			Response                         []byte
			TransportSucceeded, ContextEnded bool
			DispatchedAt, ReceivedAt         time.Time
		}{"ApplicationRotationSecretDisableResultV1", bytes.Clone(raw), writeErr == nil, ended || stageCtx.Err() != nil, dispatched, received}) != nil {
			return errApplicationSecretDisable
		}
		if writeErr != nil || ended || received.Before(dispatched) || !received.Before(until) || !current() {
			return errApplicationSecretDisable
		}
		disabled, err := parseApplicationSecretDisabled(raw, target, previous, last)
		if err != nil {
			return errApplicationSecretDisable
		}
		request := j.request
		request.EnabledVersions = nil
		for _, claim := range j.request.EnabledVersions {
			_, name, ok := escrowVersionIdentity(claim.Version, j.request.Original.Name, before.record.ProjectNumber)
			if !ok {
				return errApplicationSecretDisable
			}
			if name != j.previous {
				request.EnabledVersions = append(request.EnabledVersions, claim)
			}
		}
		if len(request.EnabledVersions) != 1 {
			return errApplicationSecretDisable
		}
		after, err = call.snapshot(withFreshReads(stageCtx), request, j.previous, "DISABLED")
		if err != nil || !current() || after.record.ObservedAt.Before(received) || !applicationSecretDisableReadback(before, after, disabled, last) {
			return errApplicationSecretDisable
		}
		ownership, err = j.owner.Observe(stageCtx)
		if err != nil || !current() || !rotationSchedulingOwnerMatches(ownership, s.request, last) || !applicationSecretDisableReadback(before, after, disabled, last) {
			return errApplicationSecretDisable
		}
		if j.writeNext("verified", struct {
			Schema, ResultSHA256 string
			Snapshot, Ownership  json.RawMessage
			VerifiedAt           time.Time
		}{"ApplicationRotationSecretDisabledVerifiedV1", backupHash(j.records["result"].data), after.data, ownership.JSON(), last}) != nil || !current() || !after.fresh(last) {
			return errApplicationSecretDisable
		}
		return nil
	})
	if stageErr != nil || ctx.Err() != nil || !s.current() || !j.matches(s, s.clock().UTC()) || !after.fresh(s.clock().UTC()) {
		return fail()
	}
	completed := s.clock().UTC()
	if !s.current() || !j.matches(s, completed) || !after.fresh(completed) {
		return fail()
	}
	completed = s.clock().UTC()
	if completed.Before(s.last) || !completed.Before(j.until) || ctx.Err() != nil || !after.fresh(completed) {
		return fail()
	}
	j.completedAt = completed
	j.completionSHA = backupHash(j.records["verified"].data)
	return after, nil
}

// DisablePreviousApplicationSecret consumes the owned immediate-retirement or
// grace-scheduling completion. Neither a public native receipt nor a saved
// journal is enough to authorize the conditional secret-version mutation.
func (c *ReadClient) DisablePreviousApplicationSecret(ctx context.Context, h *ApplicationRotationHost, owner *control.DeploymentOwnership, approval control.DeploymentApproval) error {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || h == nil || h.state == nil {
		return errApplicationSecretDisable
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := prepareApplicationRotationSecretDisabling(ctx, s, owner, approval)
	if err != nil {
		return s.refuse()
	}
	s.secretDisabling = j
	_, err = j.issue(ctx, applicationRotationSecretDisableCalls{
		snapshot: func(ctx context.Context, r ApplicationSecretStateRequest, old, state string) (applicationRotationSecretSnapshot, error) {
			return c.readApplicationRotationSecretSnapshot(ctx, s.history.source.inputs.Account, r, old, state)
		},
		disable: func(ctx context.Context, t sdkApplicationSecretDisableTarget) ([]byte, error) {
			return c.disableApplicationSecretVersion(ctx, t)
		},
	})
	if err != nil {
		return s.refuse()
	}
	return nil
}

func applicationRotationSecretRetirementOwner(s *applicationRotationHostState) *control.DeploymentOwnership {
	if s == nil || s.request.Review.Lifecycle == nil {
		return nil
	}
	if s.request.Review.Lifecycle.RetirementMode == "lock-now" && s.rotationRetiring != nil {
		return s.rotationRetiring.owner
	}
	if s.request.Review.Lifecycle.RetirementMode == "after-grace" && s.graceScheduling != nil {
		return s.graceScheduling.owner
	}
	return nil
}
