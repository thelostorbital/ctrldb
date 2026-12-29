// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type rotationRetirementIntentRecord struct {
	Schema              string                                        `json:"schema"`
	OwnerGeneration     string                                        `json:"ownerGeneration"`
	OwnerSHA256         string                                        `json:"ownerSHA256"`
	RequestEnvelope     json.RawMessage                               `json:"requestEnvelope"`
	EvidenceEnvelope    json.RawMessage                               `json:"evidenceEnvelope"`
	AuthorizationSHA256 string                                        `json:"authorizationSHA256"`
	Recovery            ApplicationRotationRecoveryObservation        `json:"recovery"`
	Handover            ApplicationRotationHandoverObservation        `json:"handover"`
	Desired             hostmongo.ApplicationRotationRetirement       `json:"desired"`
	Intent              hostmongo.ApplicationRotationRetirementIntent `json:"intent"`
	RecordedAt          time.Time                                     `json:"recordedAt"`
}

type rotationRetiredRecord struct {
	Schema       string                               `json:"schema"`
	IntentSHA256 string                               `json:"intentSHA256"`
	Retired      hostmongo.ApplicationRotationRetired `json:"retired"`
	RecordedAt   time.Time                            `json:"recordedAt"`
}

// retireNow is reached only through the separately admitted lifecycle stream.
// It consumes retained immediate-retirement custody once. Grace scheduling has
// separate durable delegation and cannot use this interactive authority.
func (s *ApplicationRotationCustody) retireNow(ctx context.Context) (ApplicationRotationRetirementResult, error) {
	if s == nil {
		return ApplicationRotationRetirementResult{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationRetirementResult, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationRotationRetirementResult{}, ErrApplicationRotationRequest
	}
	policy := s.request.request.Review.Lifecycle
	if policy == nil || policy.RetirementMode != "lock-now" || policy.GraceHours != 0 || s.retirement != nil || s.graceScheduling != nil || s.recovery == nil || s.retirementEvidence == nil || s.handover == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	p := &rotationRetirementState{started: walltime.Now(), requestSHA256: s.request.SHA256()}
	s.retirement = p // Consume before any native read; failures cannot retry.
	bounded, cancel := context.WithDeadline(ctx, s.retirementEvidence.value.ValidUntil)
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
	a := &rotationRetireAuthority{session: s, database: d, state: p}
	if a.check(bounded) != nil {
		return fail()
	}
	result, err := hostmongo.RetireApplicationRotation(bounded, d.id, d.ca, d.password, p.desired, a)
	if err != nil || p.retired == nil || *p.retired != result || p.files[1] == nil || a.check(bounded) != nil {
		return fail()
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	if err != nil {
		return fail()
	}
	now := walltime.Now()
	receipt, err := p.completedRetirement(s.root, s.pin, s.request, s.retirementEvidence.value, report, now)
	if err != nil || !receipt.MatchesOriginal(s.request, s.native.proof, s.history.desired, s.history.receipt, *s.recovery, s.recoveryStorage, s.retirementEvidence.value, report, p.started, now, now) || a.check(bounded) != nil {
		return fail()
	}
	return receipt, nil
}

// Callbacks execute synchronously with session.mu and the native gate held.
type rotationRetireAuthority struct {
	session  *ApplicationRotationCustody
	database *enrolledDatabase
	state    *rotationRetirementState
}

func (a *rotationRetireAuthority) check(ctx context.Context) error {
	if a == nil || a.session == nil || a.database == nil || a.state == nil {
		return ErrApplicationRotationRequest
	}
	s, p, d := a.session, a.state, a.database
	if s.retirement != p || p.desired.Mode != "lock-now" || p.desired.GraceHours != 0 || walltime.Now().Before(p.started) || s.request.SHA256() != p.requestSHA256 || s.recovery == nil || s.retirementEvidence == nil || s.handover == nil || s.native == nil || s.native.proof == nil || d.proof == nil || d.proof.SHA256() != s.native.proof.SHA256() || !d.pitrEnabled || d.desired.SHA256() != s.recoveryStorage.SHA256() || s.revalidate(ctx, s.request) != nil || d.recheck(ctx) != nil || p.check(s.root) != nil {
		return ErrApplicationRotationRequest
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	raw, marshalErr := json.Marshal(p.desired)
	if err != nil || marshalErr != nil || maintenanceDigest(raw) != p.configurationSHA256 || !s.retirementEvidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, walltime.Now()) || ctx.Err() != nil {
		return ErrApplicationRotationRequest
	}
	return nil
}

func (a *rotationRetireAuthority) BeforeApplicationRotationRetirement(ctx context.Context, intent hostmongo.ApplicationRotationRetirementIntent) error {
	if a == nil || a.state == nil || a.state.intent != nil || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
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
	record := rotationRetirementIntentRecord{"HostApplicationRotationRetirementIntentV1", s.owner.generation, s.owner.held.SHA256(), request, evidence, s.native.proof.SHA256(), *s.recovery, report, p.desired, intent, walltime.Now()}
	if p.write(s.root, 0, record) != nil {
		return ErrApplicationRotationRequest
	}
	copy := intent
	p.intent = &copy
	return a.RevalidateApplicationRotationRetirement(ctx, intent)
}

func (a *rotationRetireAuthority) RevalidateApplicationRotationRetirement(ctx context.Context, intent hostmongo.ApplicationRotationRetirementIntent) error {
	if a == nil || a.state == nil || a.state.intent == nil || *a.state.intent != intent || a.state.files[0] == nil || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	return nil
}

func (a *rotationRetireAuthority) RecordApplicationRotationRetired(ctx context.Context, result hostmongo.ApplicationRotationRetired) error {
	if a == nil || a.state == nil || a.state.retired != nil || a.RevalidateApplicationRotationRetirement(ctx, result.Intent) != nil || !rotationRetiredMatches(result, a.state.desired, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	p := a.state
	record := rotationRetiredRecord{"HostApplicationRotationRetiredV2", maintenanceDigest(p.files[0].data), result, walltime.Now()}
	if p.write(a.session.root, 1, record) != nil {
		return ErrApplicationRotationRequest
	}
	copy := result
	p.retired = &copy
	return a.check(ctx)
}

func (a *rotationRetireAuthority) matchesIntent(i hostmongo.ApplicationRotationRetirementIntent, now time.Time) bool {
	if a == nil || a.state == nil || a.database == nil || a.database.proof == nil {
		return false
	}
	p, d := a.state, a.database
	b := i.AdministrativeBoundary
	if i.OperationID != p.desired.OperationID || i.ConfigurationSHA256 != p.configurationSHA256 || i.ReplicaSet != d.id.ReplicaSet || i.MemberDNS != d.id.MemberDNS || i.Mode != "lock-now" || p.desired.Mode != i.Mode || p.desired.GraceHours != 0 || i.LockAfter.Location() != time.UTC || !i.LockAfter.Equal(i.StartedAt.Truncate(time.Millisecond)) ||
		!rotationSameUser(i.Old, p.desired.OldBefore) || !rotationSameUser(i.New, p.desired.NewBefore) || i.Old.ObservedAt.Location() != time.UTC || i.New.ObservedAt.Location() != time.UTC || i.Old.ObservedAt.Before(p.desired.OldBefore.ObservedAt) || i.New.ObservedAt.Before(p.desired.NewBefore.ObservedAt) ||
		i.StartedAt.Location() != time.UTC || i.StartedAt.Before(p.started) || i.StartedAt.After(now) || i.Old.ObservedAt.After(i.StartedAt) || i.New.ObservedAt.After(i.StartedAt) ||
		b.Schema != "HostApplicationAdministrativeBoundaryV1" || b.OperationID != d.proof.grant.OperationID || b.ReplicaSet != d.id.ReplicaSet || b.Node != d.id.MemberDNS || !hashPattern.MatchString(b.InventorySHA256) || b.InventorySHA256 == strings.Repeat("0", 64) ||
		b.ObservedAt.Location() != time.UTC || b.ValidUntil.Location() != time.UTC || b.ObservedAt.Before(p.started) || b.ObservedAt.After(i.StartedAt) || !now.Before(b.ValidUntil) || b.ValidUntil.After(b.ObservedAt.Add(30*time.Second)) {
		return false
	}
	for index, c := range []hostmongo.ApplicationConnections{i.OldConnections, i.NewConnections} {
		user := p.desired.Old.Name
		if index == 1 {
			user = p.desired.New.Name
		}
		if c.ReplicaSet != d.id.ReplicaSet || c.Node != d.id.MemberDNS || c.User != user || c.AuthDB != "admin" || c.Active < 0 || c.Idle < 0 || c.StartedAt.Location() != time.UTC || c.ObservedAt.Location() != time.UTC || c.StartedAt.Before(p.started) || c.ObservedAt.Before(c.StartedAt) || c.ObservedAt.After(i.StartedAt) {
			return false
		}
		if index == 0 && (c.Active != 0 || c.Idle != 0) || index == 1 && c.Active == 0 && c.Idle == 0 && !p.desired.AllowIdle {
			return false
		}
	}
	return true
}

func rotationRetiredMatches(r hostmongo.ApplicationRotationRetired, d hostmongo.ApplicationRotationRetirement, now time.Time) bool {
	old := r.Old
	return r.PostWriteMatches(hostmongo.Identity{ReplicaSet: r.Intent.ReplicaSet, MemberDNS: r.Intent.MemberDNS}, d.AllowIdle, now) && d.Mode == "lock-now" && old.User == d.Old.Name && old.AuthDB == "admin" && old.UserID == r.Intent.Old.UserID && old.OperationID == d.Old.OperationID && old.State == "authorizationLocked" && hashPattern.MatchString(old.DocumentSHA256) && old.DocumentSHA256 != strings.Repeat("0", 64) && old.ObservedAt.Location() == time.UTC && !old.ObservedAt.Before(r.Intent.StartedAt) && !old.ObservedAt.After(now) && rotationSameUser(r.New, r.Intent.New) && r.New.ObservedAt.Location() == time.UTC && !r.New.ObservedAt.Before(old.ObservedAt) && !r.New.ObservedAt.After(now)
}

var _ hostmongo.ApplicationRotationRetirementAuthority = (*rotationRetireAuthority)(nil)
