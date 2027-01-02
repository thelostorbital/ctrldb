// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errApplicationRotationPreview = errors.New("rotation review requires unchanged original history and fresh authenticated user, secret-access and backup-protection observations")

type OriginalApplicationRotationPreviewOptions struct {
	Directory                                                control.StateDirectory
	Account, Project, ApplyOperationID, OperationID, Profile string
	Lifecycle                                                hostoperation.ApplicationRotationLifecycle
	ReviewValidity                                           time.Duration
	// HostAccess issues the short-lived host credential. The review calls it
	// once, after its provider reads, so the credential's lifetime covers the
	// host work and the release alone.
	HostAccess func(context.Context) (hosttransport.Request, error)
}

// applicationRotationReviewWindow bounds one rotation review from its first
// read to its last. At live speed the protection reads alone take 40 seconds
// and use up the Troubleshooter's quota of 15 lookups a minute, so one minute
// never sufficed (live, 2 January 2027). It equals the lifetime of the
// inspection credential (owner decision, 2 January 2027). Executing a rotation
// keeps its own one-minute observations.
const applicationRotationReviewWindow = provision.HostInspectionCredentialLifetime

// OriginalApplicationRotationPreview holds consent material, not an approval
// or execution capability. The observation deadline is separate from consent
// expiry; execution must reacquire ownership and independently refresh evidence.
type OriginalApplicationRotationPreview struct {
	document, evidence []byte
	evidenceUntil      time.Time
}

func (v OriginalApplicationRotationPreview) JSON() []byte                  { return bytes.Clone(v.document) }
func (v OriginalApplicationRotationPreview) EvidenceJSON() []byte          { return bytes.Clone(v.evidence) }
func (v OriginalApplicationRotationPreview) EvidenceValidUntil() time.Time { return v.evidenceUntil }

type applicationRotationPreviewEvidence struct {
	Schema               string          `json:"schema"`
	ReviewSHA256         string          `json:"reviewSHA256"`
	HistorySHA256        string          `json:"historySHA256"`
	SourceSHA256         string          `json:"sourceSHA256"`
	UserInspectionSHA256 string          `json:"userInspectionSHA256"`
	SecretAccessSHA256   string          `json:"secretAccessSHA256"`
	ProtectionSHA256     string          `json:"protectionSHA256"`
	UserInspection       json.RawMessage `json:"userInspection"`
	SecretAccess         json.RawMessage `json:"secretAccess"`
	Protection           json.RawMessage `json:"protection"`
	StartedAt            time.Time       `json:"startedAt"`
	ObservedAt           time.Time       `json:"observedAt"`
	ValidUntil           time.Time       `json:"validUntil"`
}

type applicationRotationPreviewReads struct {
	protection func(context.Context, *diskGrowthSource) (diskGrowthProtection, error)
	secret     func(context.Context, *ApplicationHistory, string) (ApplicationSecretAccessObservation, error)
	users      func(context.Context, *ApplicationHistory, hosttransport.Request) (hosttransport.ApplicationUsersInspection, error)
}

// ReviewOriginalApplicationRotation performs read-only discovery for the first
// rotation of an originally provisioned profile. The caller supplies approved,
// journaled SSH access; this method issues no certificate, acquires no lock and
// performs no mutation. A reviewed proposal cannot replace later live admission.
func (c *ReadClient) ReviewOriginalApplicationRotation(ctx context.Context, o OriginalApplicationRotationPreviewOptions) (OriginalApplicationRotationPreview, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !rotationPreviewOptionsValid(o) {
		return OriginalApplicationRotationPreview{}, errApplicationRotationPreview
	}
	o.Lifecycle.HealthChecks = slices.Clone(o.Lifecycle.HealthChecks)
	started := c.clock().UTC()
	h, err := ReadApplicationHistory(o.Directory, o.ApplyOperationID, started)
	if err != nil {
		return OriginalApplicationRotationPreview{}, errApplicationRotationPreview
	}
	now := c.clock().UTC()
	if now.Before(started) || ctx.Err() != nil {
		return OriginalApplicationRotationPreview{}, errApplicationRotationPreview
	}
	return observeOriginalApplicationRotationPreview(ctx, h, o, c.clock, min(c.evidenceTTL, applicationRotationReviewWindow), applicationRotationPreviewReads{
		protection: c.readDiskGrowthProtection, secret: c.ObserveOriginalApplicationSecretAccess, users: c.ObserveOriginalApplicationUsers,
	})
}

func rotationPreviewOptionsValid(o OriginalApplicationRotationPreviewOptions) bool {
	return accountPattern.MatchString(o.Account) && runProjectPattern.MatchString(o.Project) && growthOperationPattern.MatchString(o.ApplyOperationID) && growthOperationPattern.MatchString(o.OperationID) && o.ApplyOperationID != o.OperationID && o.Profile != "" && o.Lifecycle.ValidFor(o.ReviewValidity)
}

func observeOriginalApplicationRotationPreview(ctx context.Context, h *ApplicationHistory, o OriginalApplicationRotationPreviewOptions, clock func() time.Time, ttl time.Duration, reads applicationRotationPreviewReads) (OriginalApplicationRotationPreview, error) {
	fail := func() (OriginalApplicationRotationPreview, error) {
		return OriginalApplicationRotationPreview{}, errApplicationRotationPreview
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > applicationRotationReviewWindow || o.HostAccess == nil || !rotationPreviewOptionsValid(o) || reads.protection == nil || reads.secret == nil || reads.users == nil {
		return fail()
	}
	o.Lifecycle.HealthChecks = slices.Clone(o.Lifecycle.HealthChecks)
	started := clock().UTC()
	if !iamValidUTC(started) || !applicationHistoryCurrent(h) || h.source.inputs.Account != o.Account || h.source.inputs.Project != o.Project || h.source.approval.Scope().OperationID != o.ApplyOperationID {
		return fail()
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return fail()
	}
	var selected host.AccessProfile
	for _, p := range desired.Profiles() {
		if p.Name == o.Profile {
			selected = p
		}
	}
	if selected.Name == "" {
		return fail()
	}
	original, err := h.originalApplicationSecretRequest(o.Profile)
	if err != nil {
		return fail()
	}
	backup, err := h.source.originalBackupConfiguration()
	if err != nil {
		return fail()
	}
	binding, err := backupConfigurationRequestBinding(backup)
	if err != nil {
		return fail()
	}
	files, err := json.Marshal(h.source.files)
	if err != nil {
		return fail()
	}
	sourceSHA := backupHash(files)
	until := started.Add(ttl)
	var access hosttransport.Request
	issued := false
	ctx, cancel := context.WithDeadline(withFreshReads(ctx), until)
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && iamValidUTC(now) && !now.Before(last) && now.Before(until) && applicationHistoryCurrent(h) && (!issued || applicationHistoryAccessMatches(h, access, now))
		last = now
		return ok
	}
	if !current() {
		return fail()
	}
	protection, err := reads.protection(ctx, h.source)
	protectionCurrent := func() bool {
		return protection.SourceSHA256 == sourceSHA && protection.RequestSHA256 == binding && !protection.ObservedAt.Before(started) && !last.Before(protection.ObservedAt) && last.Before(protection.ValidUntil) && protection.Access.MatchesConfiguration(backup, o.Account, last) && !protection.Access.ObservedAt().Before(protection.ObservedAt) && !protection.ValidUntil.After(protection.Access.ValidUntil())
	}
	if err != nil || !current() || !protectionCurrent() {
		return fail()
	}
	if protection.ValidUntil.Before(until) {
		until = protection.ValidUntil
	}
	secretFloor := last
	secretContext, cancelSecret := context.WithDeadline(ctx, until)
	secret, err := reads.secret(secretContext, h, o.Profile)
	cancelSecret()
	if err != nil || !current() || !protectionCurrent() || secret.observedAt.Before(secretFloor) || !rotationPreviewSecretOriginal(secret, original, h.source.number, last) {
		return fail()
	}
	for _, bound := range []time.Time{secret.validUntil, secret.metadata.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	accessContext, cancelAccess := context.WithDeadline(ctx, until)
	access, err = o.HostAccess(accessContext)
	cancelAccess()
	if err != nil || access.ControlRead == nil {
		return fail()
	}
	target := *access.ControlRead
	access.ControlRead = &target
	issued = true
	if !current() || !protectionCurrent() || !rotationPreviewSecretOriginal(secret, original, h.source.number, last) {
		return fail()
	}
	if access.ExpiresAt.Before(until) {
		until = access.ExpiresAt
	}
	usersFloor := last
	usersContext, cancelUsers := context.WithDeadline(ctx, until)
	users, err := reads.users(usersContext, h, access)
	cancelUsers()
	if err != nil || !current() || !protectionCurrent() || !rotationPreviewSecretOriginal(secret, original, h.source.number, last) || users.ObservedAt().Before(usersFloor) || !users.Matches(h.grant, desired, h.receipt, last) {
		return fail()
	}
	if users.ValidUntil().Before(until) {
		until = users.ValidUntil()
	}
	var observation hostoperation.ApplicationUsersObservation
	if !canonicalGrowthRecord(users.JSON(), &observation) {
		return fail()
	}
	// This producer follows original creation custody only. It cannot infer a
	// later active slot from live data or allow occupied standby connections.
	found := false
	for _, p := range observation.Pairs {
		if p.Profile != o.Profile {
			continue
		}
		if found || p.A.User != selected.User || p.B.User != selected.StandbyUser || p.A.State != "active" || p.B.State != "authorizationLocked" || p.ConnectionsB.Active != 0 || p.ConnectionsB.Idle != 0 {
			return fail()
		}
		found = true
	}
	if !found || !current() {
		return fail()
	}
	now := last
	review := hostoperation.ApplicationRotationReview{
		Schema: "ApplicationRotationReviewV2", Account: o.Account, Environment: h.source.approval.Scope().Environment, OperationID: o.OperationID, ApplyOperationID: o.ApplyOperationID,
		ApplyCompletionSHA256: backupHash(h.source.file("deployment-storage-admission-" + o.ApplyOperationID + ".deployment-terminal-result.json")),
		EnrollmentSHA256:      backupHash(h.source.file("deployment-host-enrollment-" + o.ApplyOperationID + ".receipt.json")),
		Profile:               o.Profile, ActiveUser: selected.User, StandbyUser: selected.StandbyUser, Secret: selected.Secret,
		SecretMetadataSHA256: secret.metadata.StateSHA256(), ProtectionSHA256: protection.Access.SHA256(), Observation: observation,
		CreatedAt: now, ValidUntil: now.Add(o.ReviewValidity), Lifecycle: &o.Lifecycle,
	}
	document, err := json.Marshal(review)
	if err != nil {
		return fail()
	}
	if _, err = hostoperation.ParseApplicationRotationReview(document, now); err != nil || !secret.MatchesRotationReview(review, now) {
		return fail()
	}
	evidence, err := json.Marshal(applicationRotationPreviewEvidence{
		Schema: "OriginalApplicationRotationPreviewEvidenceV1", ReviewSHA256: backupHash(document), HistorySHA256: h.SHA256(), SourceSHA256: sourceSHA,
		UserInspectionSHA256: backupHash(users.JSON()), SecretAccessSHA256: secret.SHA256(), ProtectionSHA256: protection.Access.SHA256(),
		UserInspection: users.JSON(), SecretAccess: secret.JSON(), Protection: protection.Access.JSON(), StartedAt: started, ObservedAt: now, ValidUntil: until,
	})
	if err != nil || !current() || !protectionCurrent() || !secret.MatchesRotationReview(review, last) || !users.Matches(h.grant, desired, h.receipt, last) {
		return fail()
	}
	return OriginalApplicationRotationPreview{document, evidence, until}, nil
}

func rotationPreviewSecretOriginal(secret ApplicationSecretAccessObservation, original ApplicationSecretStateRequest, number string, now time.Time) bool {
	if !secret.FreshAt(now) || len(original.EnabledVersions) != 1 {
		return false
	}
	var wire struct {
		State applicationSecretState `json:"state"`
	}
	if json.Unmarshal(secret.metadata.JSON(), &wire) != nil || wire.State.Sink.Identity != original.Original || len(wire.State.Enabled) != 1 {
		return false
	}
	claim := original.EnabledVersions[0]
	_, version, ok := escrowVersionIdentity(claim.Version, original.Original.Name, number)
	return ok && wire.State.LatestVersion == version && wire.State.Enabled[0].Version == version && wire.State.Enabled[0].Key == claim.Key && wire.State.Enabled[0].HostReportedSHA256 == claim.HostReportedSHA256
}
