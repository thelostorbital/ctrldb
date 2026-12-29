// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type rotationPublicationIntent struct {
	Schema                string             `json:"schema"`
	RequestSHA256         string             `json:"requestSHA256"`
	CredentialProofSHA256 string             `json:"credentialProofSHA256"`
	PreviousVersion       EscrowVersionWrite `json:"previousVersion"`
	Parent                string             `json:"parent"`
	PayloadSHA256         string             `json:"payloadSHA256"`
	StartedAt             time.Time          `json:"startedAt"`
}

type rotationPublicationResult struct {
	Schema       string             `json:"schema"`
	IntentSHA256 string             `json:"intentSHA256"`
	Version      EscrowVersionWrite `json:"version"`
	RecordedAt   time.Time          `json:"recordedAt"`
}

// publishPrepared remains private until durable handover and live-state
// recovery are connected. It consumes only this session's proven credential,
// writes one version, and never retries an ambiguous write. V1 preparation
// consent cannot reach publication. A result is evidence, not restart consent
// or authority to retire either user or secret version.
func (s *ApplicationRotationCustody) publishPrepared(ctx context.Context) (ApplicationRotationPublicationResult, error) {
	if s == nil {
		return ApplicationRotationPublicationResult{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(result ApplicationRotationPublicationResult) (ApplicationRotationPublicationResult, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return result, ErrApplicationRotationRequest
	}
	p := s.preparation
	if p == nil || p.publicationAttempted || p.prepared == nil || p.intent == nil || p.files[3] == nil || p.files[4] != nil || s.request.request.Review.Schema != "ApplicationRotationReviewV2" || s.recovery == nil || s.evidence == nil || s.revalidate(ctx, s.request) != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	started := walltime.Now()
	preparation, err := p.completedResult(s.root, s.request, s.native.proof.Configuration().PrivateAddress, started)
	if err != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	previous := s.evidence.value.EnabledVersion
	p.publicationAttempted = true
	bounded, cancel := context.WithDeadline(ctx, s.evidence.value.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	d, err := openEnrolledDatabase(bounded, s.root, s.native.releaseKey, s.native.version, s.pin)
	if err != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	defer d.close()
	a := &rotationPrepareAuthority{session: s, database: d, state: p}
	if a.check(bounded) != nil || !d.pitrEnabled || d.desired.SHA256() != s.recoveryStorage.SHA256() || !rotationPreparedMatches(*p.prepared, p.desired, walltime.Now()) {
		return fail(ApplicationRotationPublicationResult{})
	}
	profile, ok := s.rotationPublicationProfile()
	if !ok {
		return fail(ApplicationRotationPublicationResult{})
	}
	credential := p.credential.CopyBytes()
	credentialMatches := maintenanceDigest(credential) == p.credentialSHA256
	clear(credential)
	if !credentialMatches {
		return fail(ApplicationRotationPublicationResult{})
	}
	uri, err := host.ApplicationURI(profile, p.credential, d.proof.Configuration().PrivateAddress, d.id.ReplicaSet)
	if err != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	value := uri.CopyBytes()
	defer clear(value)
	number := d.proof.Configuration().Resources.ProjectNumber
	token, err := readEscrowToken(bounded, s.metadata, s.history.desired.Writer(), number)
	if err != nil || a.check(bounded) != nil || !rotationPublicationUsersMatch(bounded, d, p) {
		return fail(ApplicationRotationPublicationResult{})
	}
	intent := rotationPublicationIntent{"HostApplicationRotationPublicationIntentV1", p.requestSHA256, maintenanceDigest(p.files[3].data), s.evidence.value.EnabledVersion, profile.Secret, maintenanceDigest(value), walltime.Now()}
	if p.write(s.root, 4, intent) != nil || a.check(bounded) != nil || !rotationPublicationUsersMatch(bounded, d, p) || a.check(bounded) != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	version, err := addEscrowVersion(bounded, s.api, profile.Secret, number, s.history.desired.ReplicationRegions(), token, value, intent.StartedAt)
	if err != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	version.Key, version.SHA256 = "app-"+profile.Name, intent.PayloadSHA256
	result := rotationPublicationResult{"HostApplicationRotationPublicationResultV1", maintenanceDigest(p.files[4].data), version, walltime.Now()}
	// Persist a validated acknowledgement even if the request/owner expired
	// during the POST. This performs no provider mutation and grants no authority.
	if p.write(s.root, 5, result) != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	receipt, err := p.completedPublication(s.root, s.request, preparation, previous, started, walltime.Now())
	if err != nil {
		return fail(ApplicationRotationPublicationResult{})
	}
	// The old one-version observation cannot authorize any post-publication
	// step. Subsequent work needs independently collected two-version evidence.
	s.clearRecoveryEvidence()
	p.credential = host.Secret{}
	if s.revalidate(bounded, s.request) != nil {
		return fail(receipt)
	}
	return receipt, nil
}

func (s *ApplicationRotationCustody) rotationPublicationProfile() (host.AccessProfile, bool) {
	if s == nil || s.preparation == nil {
		return host.AccessProfile{}, false
	}
	r, p := s.request.request.Review, s.preparation
	for _, profile := range s.history.desired.Profiles() {
		if profile.Name != r.Profile {
			continue
		}
		if profile.Secret != r.Secret || p.desired.Active.Name != r.ActiveUser || p.desired.Standby.Name != r.StandbyUser || profile.User != r.ActiveUser || profile.StandbyUser != r.StandbyUser {
			return host.AccessProfile{}, false
		}
		profile.User = p.desired.Standby.Name
		return profile, true
	}
	return host.AccessProfile{}, false
}

func rotationPublicationUsersMatch(ctx context.Context, d *enrolledDatabase, p *rotationPreparationState) bool {
	if d == nil || p == nil || p.prepared == nil {
		return false
	}
	active, err := hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, p.desired.Active)
	if err != nil || !rotationSameUser(active, p.desired.ActiveBefore) {
		return false
	}
	standby, err := hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, p.desired.Standby)
	return err == nil && rotationSameUser(standby, p.prepared.Standby) && d.recheck(ctx) == nil
}
