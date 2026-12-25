// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// This capability is created only by a retained native session. Existing files
// cannot reconstruct it: even a complete prior schedule forbids a second write.
type applicationGraceSchedulingState struct {
	started             time.Time
	requestSHA256       string
	desired             hostmongo.ApplicationRotationRetirement
	configurationSHA256 string
	schedule            *applicationGraceSchedule
	retired             *hostmongo.ApplicationRotationRetired
	files               [2]*enrollmentFileRecord
}

func (p *applicationGraceSchedulingState) check(root *os.Root) error {
	if root == nil {
		return ErrApplicationRotationRequest
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrApplicationRotationRequest
	}
	entries, readErr := dir.ReadDir(2049)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 2048 {
		return ErrApplicationRotationRequest
	}
	seen := [2]bool{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "application-grace.schedule") {
			continue
		}
		index := -1
		for i, name := range graceScheduleNames {
			if e.Name() == name {
				index = i
			}
		}
		if index < 0 || p == nil || p.files[index] == nil || seen[index] {
			return ErrApplicationRotationRequest
		}
		seen[index] = true
	}
	if p == nil {
		return nil
	}
	missing := false
	for i, file := range p.files {
		if file == nil {
			missing = true
			continue
		}
		if missing || !seen[i] || len(file.data) == 0 || len(file.data) > 512<<10 {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(graceScheduleNames[i])
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, graceScheduleNames[i], int64(len(file.data)))
		after, statErr := root.Lstat(graceScheduleNames[i])
		if err != nil || statErr != nil || !os.SameFile(before, after) || !bytes.Equal(raw, file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}
func (p *applicationGraceSchedulingState) write(root *os.Root, index int, value any) error {
	if p == nil || index < 0 || index >= len(p.files) || p.files[index] != nil || index > 0 && p.files[index-1] == nil || p.check(root) != nil {
		return ErrApplicationRotationRequest
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > 512<<10 {
		return ErrApplicationRotationRequest
	}
	info, err := writeEnrollmentFileIdentity(root, graceScheduleNames[index], raw)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	p.files[index] = &enrollmentFileRecord{data: raw, identity: info}
	return p.check(root)
}

// scheduleGrace is dispatched only by the explicit lifecycle route. Controller
// orchestration and alert delivery remain separate. It schedules metadata once; the later
// worker receives only the separately signed, durable limited delegation.
func (s *ApplicationRotationCustody) scheduleGrace(ctx context.Context) (ApplicationGraceSchedulingResult, error) {
	if s == nil {
		return ApplicationGraceSchedulingResult{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationGraceSchedulingResult, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationGraceSchedulingResult{}, ErrApplicationRotationRequest
	}
	policy := s.request.request.Review.Lifecycle
	if policy == nil || policy.RetirementMode != "after-grace" || policy.GraceHours != 24 || s.graceScheduling != nil || s.retirement != nil || s.graceDelegation == nil || s.recovery == nil || s.retirementEvidence == nil || s.handover == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	p := &applicationGraceSchedulingState{started: walltime.Now(), requestSHA256: s.request.SHA256()}
	s.graceScheduling = p // Consume before opening the database; no retry on this handle.
	bounded, cancel := context.WithDeadline(ctx, s.graceDelegation.value.ScheduleBefore)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	d, err := openEnrolledDatabase(bounded, s.root, s.native.releaseKey, s.native.version, s.pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	if d.proof.SHA256() != s.native.proof.SHA256() || !d.pitrEnabled || d.desired.SHA256() != s.recoveryStorage.SHA256() {
		return fail()
	}
	p.desired, err = readRotationRetirement(bounded, d, s.history, s.request, s.handover)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(p.desired)
	if err != nil {
		return fail()
	}
	p.configurationSHA256 = maintenanceDigest(raw)
	a := &applicationGraceSchedulingAuthority{session: s, database: d, state: p}
	if a.check(bounded) != nil {
		return fail()
	}
	result, err := hostmongo.RetireApplicationRotation(bounded, d.id, d.ca, d.password, p.desired, a)
	if err != nil || p.retired == nil || *p.retired != result || p.files[1] == nil || a.check(bounded) != nil {
		return fail()
	}
	receipt, err := p.completedResult(s.root, walltime.Now())
	if err != nil {
		return fail()
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	completed := walltime.Now()
	if err != nil || !receipt.MatchesOriginal(s.request, s.graceDelegation.value, s.history.desired, s.history.receipt, report, p.started, completed, completed) || bounded.Err() != nil {
		return fail()
	}
	return receipt, nil
}

// ApplicationGraceSchedulingResult carries the exact configuration observations
// and durable record identities needed to verify a scheduling response. It is
// evidence only: it cannot authorize scheduling or reconstruct native custody.
type ApplicationGraceSchedulingResult struct {
	Schema           string                                  `json:"schema"`
	RequestSHA256    string                                  `json:"requestSHA256"`
	DelegationSHA256 string                                  `json:"delegationSHA256"`
	Desired          hostmongo.ApplicationRotationRetirement `json:"desired"`
	Scheduled        hostmongo.ApplicationRotationRetired    `json:"scheduled"`
	IntentSHA256     string                                  `json:"intentSHA256"`
	ResultSHA256     string                                  `json:"resultSHA256"`
	IntentRecordedAt time.Time                               `json:"intentRecordedAt"`
	RecordedAt       time.Time                               `json:"recordedAt"`
}

func (p *applicationGraceSchedulingState) completedResult(root *os.Root, now time.Time) (ApplicationGraceSchedulingResult, error) {
	fail := func() (ApplicationGraceSchedulingResult, error) {
		return ApplicationGraceSchedulingResult{}, ErrApplicationRotationRequest
	}
	if p == nil || p.schedule == nil || p.retired == nil || p.files[0] == nil || p.files[1] == nil || now.IsZero() || now.Location() != time.UTC || p.check(root) != nil {
		return fail()
	}
	if p.started.IsZero() || now.Before(p.started) || p.schedule.intent.StartedAt.Before(p.started) || !now.Before(p.schedule.scheduleBefore) || !p.schedule.request.fresh(now) {
		return fail()
	}
	var record applicationGraceScheduledRecord
	desired, err := json.Marshal(p.desired)
	retained, retainedErr := json.Marshal(p.schedule.desired)
	if err != nil || retainedErr != nil || !bytes.Equal(desired, retained) || maintenanceDigest(desired) != p.configurationSHA256 || p.requestSHA256 != p.schedule.request.SHA256() || p.schedule.digest != maintenanceDigest(p.files[0].data) || !p.schedule.scope.valid() || !decodeAutomationRecord(p.files[1].data, &record) || record.Scheduled != *p.retired || !graceScheduledResultMatches(*p.schedule, record, now) {
		return fail()
	}
	// Decode a separate copy: callers must not alias the retained user inventory.
	var copiedDesired hostmongo.ApplicationRotationRetirement
	if json.Unmarshal(desired, &copiedDesired) != nil {
		return fail()
	}
	return ApplicationGraceSchedulingResult{
		Schema: "HostApplicationGraceSchedulingResultV2", RequestSHA256: p.requestSHA256,
		DelegationSHA256: p.schedule.scope.DelegationSHA256, Desired: copiedDesired,
		Scheduled: record.Scheduled, IntentSHA256: p.schedule.digest,
		ResultSHA256:     maintenanceDigest(p.files[1].data),
		IntentRecordedAt: p.schedule.recordedAt, RecordedAt: record.RecordedAt,
	}, nil
}

type applicationGraceSchedulingAuthority struct {
	session  *ApplicationRotationCustody
	database *enrolledDatabase
	state    *applicationGraceSchedulingState
}

func (a *applicationGraceSchedulingAuthority) check(ctx context.Context) error {
	if a == nil || a.session == nil || a.database == nil || a.state == nil {
		return ErrApplicationRotationRequest
	}
	s, p, d := a.session, a.state, a.database
	now := walltime.Now()
	if s.graceScheduling != p || s.retirement != nil || s.graceDelegation == nil || s.recovery == nil || s.retirementEvidence == nil || s.handover == nil || s.native == nil || s.native.proof == nil || d.proof == nil || d.proof.SHA256() != s.native.proof.SHA256() || !d.pitrEnabled || d.desired.SHA256() != s.recoveryStorage.SHA256() || s.request.SHA256() != p.requestSHA256 || p.desired.Mode != "after-grace" || p.desired.GraceHours != 24 || now.Before(p.started) || now.Before(s.graceDelegation.value.IssuedAt) || !now.Before(s.graceDelegation.value.ScheduleBefore) || s.revalidate(ctx, s.request) != nil || d.recheck(ctx) != nil || p.check(s.root) != nil {
		return ErrApplicationRotationRequest
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	raw, marshalErr := json.Marshal(p.desired)
	if err != nil || marshalErr != nil || maintenanceDigest(raw) != p.configurationSHA256 || !s.retirementEvidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	grant, err := verifyApplicationGraceDelegation(s.root, s.pin, s.graceDelegation.signed)
	expected, draftErr := DraftApplicationGraceDelegation(s.request, report, s.retirementEvidence.value, s.graceDelegation.value.IssuedAt)
	if err != nil || draftErr != nil || grant.value != expected || grant.value != s.graceDelegation.value || grant.digest != s.graceDelegation.digest || !walltime.Now().Before(grant.value.ScheduleBefore) || ctx.Err() != nil {
		return ErrApplicationRotationRequest
	}
	return nil
}
func (a *applicationGraceSchedulingAuthority) BeforeApplicationRotationRetirement(ctx context.Context, intent hostmongo.ApplicationRotationRetirementIntent) error {
	if a == nil || a.state == nil || a.state.schedule != nil || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	s, p := a.session, a.state
	request, err := s.request.authenticatedEnvelope(s.root, s.pin, walltime.Now())
	if err != nil {
		return ErrApplicationRotationRequest
	}
	evidence, err := s.retirementEvidence.signedEnvelope(s.root, s.pin)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	if err != nil || a.check(ctx) != nil {
		return ErrApplicationRotationRequest
	}
	record := applicationGraceScheduleRecord{Schema: "HostApplicationGraceScheduleV1", Retirement: rotationRetirementIntentRecord{"HostApplicationRotationRetirementIntentV1", s.owner.generation, s.owner.held.SHA256(), request, evidence, s.native.proof.SHA256(), *s.recovery, report, p.desired, intent, walltime.Now()}, DelegationEnvelope: bytes.Clone(s.graceDelegation.signed)}
	raw, err := json.Marshal(record)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	schedule, err := verifyApplicationGraceSchedule(s.root, s.pin, raw, s.native.proof.SHA256(), s.history, s.recoveryStorage, walltime.Now())
	if err != nil || p.write(s.root, 0, record) != nil {
		return ErrApplicationRotationRequest
	}
	p.schedule = &schedule
	return a.RevalidateApplicationRotationRetirement(ctx, intent)
}
func (a *applicationGraceSchedulingAuthority) matchesIntent(i hostmongo.ApplicationRotationRetirementIntent, now time.Time) bool {
	if a == nil || a.state == nil || a.session == nil || a.session.graceDelegation == nil || a.database == nil {
		return false
	}
	p := a.state
	return now.Before(a.session.graceDelegation.value.ScheduleBefore) && i.ReplicaSet == a.database.id.ReplicaSet && i.MemberDNS == a.database.id.MemberDNS && !i.StartedAt.Before(p.started) && !i.AdministrativeBoundary.ObservedAt.Before(p.started) && !i.OldConnections.StartedAt.Before(p.started) && !i.NewConnections.StartedAt.Before(p.started) && graceSchedulingIntentMatches(a.session.request, a.session.graceDelegation.value, p.desired, i, now)
}
func (a *applicationGraceSchedulingAuthority) RevalidateApplicationRotationRetirement(ctx context.Context, intent hostmongo.ApplicationRotationRetirementIntent) error {
	if a == nil || a.state == nil || a.state.schedule == nil || a.state.files[0] == nil || a.state.schedule.intent != intent || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	return nil
}
func (a *applicationGraceSchedulingAuthority) RecordApplicationRotationRetired(ctx context.Context, result hostmongo.ApplicationRotationRetired) error {
	if a == nil || a.state == nil || a.state.retired != nil || a.RevalidateApplicationRotationRetirement(ctx, result.Intent) != nil {
		return ErrApplicationRotationRequest
	}
	p := a.state
	record := applicationGraceScheduledRecord{"HostApplicationGraceScheduledV2", maintenanceDigest(p.files[0].data), result, walltime.Now()}
	if !graceScheduledResultMatches(*p.schedule, record, walltime.Now()) || p.write(a.session.root, 1, record) != nil {
		return ErrApplicationRotationRequest
	}
	copy := result
	p.retired = &copy
	return a.check(ctx)
}

var _ hostmongo.ApplicationRotationRetirementAuthority = (*applicationGraceSchedulingAuthority)(nil)

// observeCompletedGraceScheduling is a completeness observation, never signed
// authority. Native worker admission still verifies the original enrollment,
// signatures, scope and current metadata. Quiescence cannot hide a scheduling
// command that may outlive a lost controller process or connection.
func observeCompletedGraceScheduling(root *os.Root, now time.Time) (string, error) {
	fail := func() (string, error) { return "", ErrApplicationRotationRequest }
	if root == nil || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	if graceScheduleAbsent(root) {
		return "", nil
	}
	p := &applicationGraceSchedulingState{}
	for i, name := range graceScheduleNames {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, 512<<10)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) {
			return fail()
		}
		p.files[i] = &enrollmentFileRecord{data: raw, identity: after}
	}
	var intent applicationGraceScheduleRecord
	var result applicationGraceScheduledRecord
	if !decodeAutomationRecord(p.files[0].data, &intent) || !decodeAutomationRecord(p.files[1].data, &result) || intent.Schema != "HostApplicationGraceScheduleV1" || intent.Retirement.Schema != "HostApplicationRotationRetirementIntentV1" {
		return fail()
	}
	r := intent.Retirement
	var requestEnvelope ApplicationRotationEnvelope
	var grantEnvelope ApplicationGraceDelegationEnvelope
	var grant ApplicationGraceDelegation
	if !decodeAutomationRecord(r.RequestEnvelope, &requestEnvelope) || requestEnvelope.Schema != "HostApplicationRotationEnvelopeV1" || len(requestEnvelope.Signature) != 64 || !decodeAutomationRecord(intent.DelegationEnvelope, &grantEnvelope) || grantEnvelope.Schema != "HostApplicationGraceDelegationEnvelopeV1" || len(grantEnvelope.Signature) != 64 || !decodeAutomationRecord(grantEnvelope.Delegation, &grant) || grant.Schema != "HostApplicationGraceDelegationV1" || grant.IssuedAt.Location() != time.UTC || grant.ScheduleBefore.Location() != time.UTC {
		return fail()
	}
	request, err := ParseApplicationRotationRequest(requestEnvelope.Request, r.RecordedAt)
	if err != nil || r.RecordedAt.IsZero() || r.RecordedAt.Location() != time.UTC || r.RecordedAt.After(now) || r.RecordedAt.Before(grant.IssuedAt) || !r.RecordedAt.Before(grant.ScheduleBefore) || !graceSchedulingIntentMatches(request, grant, r.Desired, r.Intent, r.RecordedAt) {
		return fail()
	}
	schedule := applicationGraceSchedule{request: request, desired: r.Desired, intent: r.Intent, digest: maintenanceDigest(p.files[0].data), recordedAt: r.RecordedAt, scheduleBefore: grant.ScheduleBefore}
	if !graceScheduledResultMatches(schedule, result, now) || p.check(root) != nil {
		return fail()
	}
	raw, err := json.Marshal([2]string{maintenanceDigest(p.files[0].data), maintenanceDigest(p.files[1].data)})
	if err != nil {
		return fail()
	}
	return maintenanceDigest(raw), nil
}
