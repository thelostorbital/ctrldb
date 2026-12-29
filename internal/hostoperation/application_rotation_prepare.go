// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// prepareStandby is internal until the full rotation command and subsequent
// publication/handover lifecycle are connected. It consumes this session's one
// attempt; it never resumes an intent or replaces a previously prepared password.
// The caller receives no credential. Native authority is constructed here only,
// never from a caller-supplied interface, saved journal or historical receipt.
func (s *ApplicationRotationCustody) prepareStandby(ctx context.Context) (ApplicationRotationPreparationResult, error) {
	if s == nil {
		return ApplicationRotationPreparationResult{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationPreparationResult, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationRotationPreparationResult{}, ErrApplicationRotationRequest
	}
	if s.preparation != nil || s.recovery == nil || s.evidence == nil || s.revalidate(ctx, s.request) != nil || !s.evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, walltime.Now()) || (*rotationPreparationState)(nil).check(s.root) != nil {
		return fail()
	}
	p := &rotationPreparationState{started: walltime.Now(), requestSHA256: s.request.SHA256()}
	s.preparation = p
	bounded, cancel := context.WithDeadline(ctx, s.evidence.value.ValidUntil)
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
	p.desired, err = readRotationPreparation(bounded, d, s.history, s.request.request.Review)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(p.desired)
	if err != nil {
		return fail()
	}
	p.configurationSHA256 = maintenanceDigest(raw)
	p.credential, err = host.NewDatabasePassword()
	if err != nil {
		return fail()
	}
	value := p.credential.CopyBytes()
	sum := sha256.Sum256(value)
	clear(value)
	p.credentialSHA256 = hex.EncodeToString(sum[:])
	authority := &rotationPrepareAuthority{session: s, database: d, state: p}
	if authority.check(bounded) != nil {
		return fail()
	}
	prepared, err := hostmongo.PrepareApplicationRotation(bounded, d.id, d.ca, d.password, p.desired, p.credential, authority)
	if err != nil || p.prepared == nil || *p.prepared != prepared || p.files[1] == nil || authority.check(bounded) != nil {
		return fail()
	}
	proofIntent := rotationCredentialIntentRecord{"HostApplicationRotationCredentialIntentV1", maintenanceDigest(p.files[1].data), p.desired.Standby.Name, d.proof.Configuration().PrivateAddress, p.credentialSHA256, walltime.Now()}
	if p.write(s.root, 2, proofIntent) != nil || authority.check(bounded) != nil {
		return fail()
	}
	proof, err := hostmongo.ProveApplicationAccess(bounded, d.id, d.ca, proofIntent.Address, p.desired.Standby, p.credential)
	now := walltime.Now()
	if err != nil || !rotationCredentialProofMatches(proof, proofIntent, p.desired.Standby, now) || authority.check(bounded) != nil {
		return fail()
	}
	record := rotationCredentialResultRecord{"HostApplicationRotationCredentialResultV1", maintenanceDigest(p.files[2].data), proof, walltime.Now()}
	if p.write(s.root, 3, record) != nil || authority.check(bounded) != nil {
		return fail()
	}
	completed := walltime.Now()
	result, err := p.completedResult(s.root, s.request, proofIntent.Address, completed)
	if err != nil || !result.MatchesOriginal(s.request, s.native.proof, s.history.desired, s.history.receipt, p.started, completed, completed) || authority.check(bounded) != nil {
		return fail()
	}
	return result, nil
}

func readRotationPreparation(ctx context.Context, d *enrolledDatabase, h applicationAccessHistory, review ApplicationRotationReview) (hostmongo.ApplicationRotationPreparation, error) {
	fail := func() (hostmongo.ApplicationRotationPreparation, error) {
		return hostmongo.ApplicationRotationPreparation{}, ErrApplicationRotationRequest
	}
	if ctx == nil || ctx.Err() != nil || d == nil || d.proof == nil || h.digest != review.Observation.OriginalReceiptSHA256 || h.desired.SHA256() != review.Observation.ConfigurationSHA256 {
		return fail()
	}
	desired, err := rotationPreparationTargets(h, review)
	if err != nil {
		return fail()
	}
	activeExpected, standbyExpected := desired.ActiveBefore, desired.StandbyBefore
	desired.ActiveBefore, err = hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, desired.Active)
	if err != nil || !rotationSameUser(activeExpected, desired.ActiveBefore) || desired.ActiveBefore.State != "active" {
		return fail()
	}
	desired.StandbyBefore, err = hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, desired.Standby)
	if err != nil || !rotationSameUser(standbyExpected, desired.StandbyBefore) || desired.StandbyBefore.State != "authorizationLocked" || d.recheck(ctx) != nil {
		return fail()
	}
	return desired, nil
}

// rotationPreparationTargets maps only the approved original inventory. Native
// admission still replaces the observation times with fresh database reads.
func rotationPreparationTargets(h applicationAccessHistory, review ApplicationRotationReview) (hostmongo.ApplicationRotationPreparation, error) {
	fail := func() (hostmongo.ApplicationRotationPreparation, error) {
		return hostmongo.ApplicationRotationPreparation{}, ErrApplicationRotationRequest
	}
	if h.digest != review.Observation.OriginalReceiptSHA256 || h.desired.SHA256() != review.Observation.ConfigurationSHA256 {
		return fail()
	}
	desired := hostmongo.ApplicationRotationPreparation{OperationID: review.OperationID}
	profiles := h.desired.Profiles()
	if len(profiles) == 0 || len(profiles) != len(h.receipt.Profiles) || len(profiles) != len(review.Observation.Pairs) {
		return fail()
	}
	for i, p := range profiles {
		original := h.receipt.Profiles[i]
		if original.Profile != p.Name {
			return fail()
		}
		a := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: slices.Clone(p.Databases), OperationID: original.Identity.OperationID}
		b := hostmongo.ApplicationUser{Name: p.StandbyUser, Role: p.Role, Databases: slices.Clone(p.Databases), OperationID: original.Standby.OperationID}
		desired.Users = append(desired.Users, a, b)
		if p.Name != review.Profile {
			continue
		}
		pair := review.Observation.Pairs[i]
		if pair.Profile != p.Name {
			return fail()
		}
		desired.Active, desired.Standby, desired.ActiveBefore, desired.StandbyBefore = a, b, pair.A, pair.B
		if review.ActiveUser == b.Name {
			desired.Active, desired.Standby, desired.ActiveBefore, desired.StandbyBefore = b, a, pair.B, pair.A
		}
		if desired.Active.Name != review.ActiveUser || desired.Standby.Name != review.StandbyUser {
			return fail()
		}
	}
	if desired.Active.Name == "" {
		return fail()
	}
	return desired, nil
}

// Callbacks execute synchronously while prepareStandby holds session.mu. Close
// cancels the session before waiting for that mutex, interrupting these reads.
type rotationPrepareAuthority struct {
	session  *ApplicationRotationCustody
	database *enrolledDatabase
	state    *rotationPreparationState
}

func (a *rotationPrepareAuthority) check(ctx context.Context) error {
	if a == nil || a.session == nil || a.database == nil || a.state == nil {
		return ErrApplicationRotationRequest
	}
	s, p := a.session, a.state
	now := walltime.Now()
	if s.preparation != p || now.Before(p.started) || s.request.SHA256() != p.requestSHA256 || s.recovery == nil || s.evidence == nil || a.database.proof == nil || s.native == nil || s.native.proof == nil || a.database.proof.SHA256() != s.native.proof.SHA256() || s.revalidate(ctx, s.request) != nil || a.database.recheck(ctx) != nil || p.check(s.root) != nil {
		return ErrApplicationRotationRequest
	}
	finished := walltime.Now()
	if finished.Before(now) || !s.evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, finished) {
		return ErrApplicationRotationRequest
	}
	return nil
}

func (a *rotationPrepareAuthority) BeforeApplicationRotationPrepare(ctx context.Context, intent hostmongo.ApplicationRotationPrepareIntent) error {
	if a == nil || a.state == nil || a.state.intent != nil || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	s, p := a.session, a.state
	envelope, err := s.request.authenticatedEnvelope(s.root, s.pin, walltime.Now())
	if err != nil {
		return ErrApplicationRotationRequest
	}
	record := rotationPrepareIntentRecord{Schema: "HostApplicationRotationPrepareIntentV2", OwnerGeneration: s.owner.generation, OwnerSHA256: s.owner.held.SHA256(), Request: s.request.request, RequestEnvelope: envelope, AuthorizationSHA256: s.native.proof.SHA256(), Recovery: *s.recovery, ControllerEvidence: s.evidence.value, Desired: p.desired, Intent: intent, RecordedAt: walltime.Now()}
	if p.write(s.root, 0, record) != nil {
		return ErrApplicationRotationRequest
	}
	copy := intent
	p.intent = &copy
	return a.RevalidateApplicationRotationPrepare(ctx, intent)
}

func (a *rotationPrepareAuthority) RevalidateApplicationRotationPrepare(ctx context.Context, intent hostmongo.ApplicationRotationPrepareIntent) error {
	if a == nil || a.state == nil || a.state.intent == nil || *a.state.intent != intent || a.state.files[0] == nil || a.check(ctx) != nil || !a.matchesIntent(intent, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	return nil
}

func (a *rotationPrepareAuthority) RecordApplicationRotationPrepared(ctx context.Context, result hostmongo.ApplicationRotationPrepared) error {
	if a == nil || a.state == nil || a.state.prepared != nil || a.RevalidateApplicationRotationPrepare(ctx, result.Intent) != nil {
		return ErrApplicationRotationRequest
	}
	p := a.state
	if !rotationPreparedMatches(result, p.desired, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	record := rotationPreparedRecord{"HostApplicationRotationPreparedV1", maintenanceDigest(p.files[0].data), result, walltime.Now()}
	if p.write(a.session.root, 1, record) != nil {
		return ErrApplicationRotationRequest
	}
	copy := result
	p.prepared = &copy
	return a.check(ctx)
}

func (a *rotationPrepareAuthority) matchesIntent(i hostmongo.ApplicationRotationPrepareIntent, now time.Time) bool {
	if a == nil || a.state == nil || a.database == nil || a.database.proof == nil {
		return false
	}
	p, d := a.state, a.database
	b := i.AdministrativeBoundary
	return i.OperationID == p.desired.OperationID && i.ConfigurationSHA256 == p.configurationSHA256 && i.CredentialSHA256 == p.credentialSHA256 && hashPattern.MatchString(i.CredentialSHA256) && i.CredentialSHA256 != strings.Repeat("0", 64) && i.ReplicaSet == d.id.ReplicaSet && i.MemberDNS == d.id.MemberDNS &&
		rotationSameUser(i.Active, p.desired.ActiveBefore) && rotationSameUser(i.Standby, p.desired.StandbyBefore) && i.Active.ObservedAt.Location() == time.UTC && i.Standby.ObservedAt.Location() == time.UTC && !i.Active.ObservedAt.Before(p.desired.ActiveBefore.ObservedAt) && !i.Standby.ObservedAt.Before(p.desired.StandbyBefore.ObservedAt) &&
		i.StartedAt.Location() == time.UTC && !i.StartedAt.Before(p.started) && !i.StartedAt.After(now) && !i.Active.ObservedAt.After(i.StartedAt) && !i.Standby.ObservedAt.After(i.StartedAt) &&
		b.Schema == "HostApplicationAdministrativeBoundaryV1" && b.OperationID == d.proof.grant.OperationID && b.ReplicaSet == d.id.ReplicaSet && b.Node == d.id.MemberDNS && hashPattern.MatchString(b.InventorySHA256) && b.InventorySHA256 != strings.Repeat("0", 64) &&
		b.ObservedAt.Location() == time.UTC && b.ValidUntil.Location() == time.UTC && !b.ObservedAt.Before(p.started) && !b.ObservedAt.After(i.StartedAt) && now.Before(b.ValidUntil) && !b.ValidUntil.After(b.ObservedAt.Add(30*time.Second))
}

func rotationSameUser(a, b hostmongo.ApplicationUserState) bool {
	a.ObservedAt, b.ObservedAt = time.Time{}, time.Time{}
	return a == b
}
func rotationPreparedMatches(r hostmongo.ApplicationRotationPrepared, d hostmongo.ApplicationRotationPreparation, now time.Time) bool {
	s := r.Standby
	return s.User == d.Standby.Name && s.AuthDB == "admin" && s.UserID == r.Intent.Standby.UserID && s.OperationID == d.Standby.OperationID && s.State == "active" && hashPattern.MatchString(s.DocumentSHA256) && s.DocumentSHA256 != strings.Repeat("0", 64) && s.ObservedAt.Location() == time.UTC && !s.ObservedAt.Before(r.Intent.StartedAt) && !s.ObservedAt.After(now)
}
func rotationCredentialProofMatches(p hostmongo.ApplicationAccessProof, i rotationCredentialIntentRecord, u hostmongo.ApplicationUser, now time.Time) bool {
	return (u.Role == "read" || u.Role == "readWrite") && len(u.Databases) > 0 && p.User == u.Name && p.User == i.User && p.Address == i.Address && p.Database == slices.Min(u.Databases) && p.Authenticated && p.AdminReadRefused && p.WrongPasswordRefused && p.WriteReadVerified == (u.Role == "readWrite") && p.ObservedAt.Location() == time.UTC && !p.ObservedAt.Before(i.RecordedAt) && !p.ObservedAt.After(now)
}

var _ hostmongo.ApplicationRotationPrepareAuthority = (*rotationPrepareAuthority)(nil)
