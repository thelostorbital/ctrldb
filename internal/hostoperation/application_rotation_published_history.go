// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// rotationPublishedHistory is read evidence, never a preparation state. The
// controller signature authenticates historical consent; local custody protects
// the recorded effects. Fresh provider inventory and native user observations
// must establish the actual effects before handover can proceed.
type rotationPublishedHistory struct {
	files            [len(rotationPreparationNames)]*enrollmentFileRecord
	preparation      rotationPrepareIntentRecord
	prepared         rotationPreparedRecord
	credentialIntent rotationCredentialIntentRecord
	credentialResult rotationCredentialResultRecord
	publication      rotationPublicationIntent
	result           rotationPublicationResult
}

func (h *rotationPublishedHistory) check(root *os.Root) error {
	if h == nil {
		return ErrApplicationRotationRequest
	}
	// Reuse only the read-side inode/content guard. No credential or mutation
	// callback is reconstructed, and this temporary guard never leaves this call.
	return (&rotationPreparationState{files: h.files}).check(root)
}

func loadRotationPublishedHistory(root *os.Root, pin string, current ParsedApplicationRotationRequest, now time.Time) (*rotationPublishedHistory, error) {
	fail := func() (*rotationPublishedHistory, error) { return nil, ErrApplicationRotationRequest }
	if root == nil || now.IsZero() || now.Location() != time.UTC || !current.fresh(now) || current.request.Review.Schema != "ApplicationRotationReviewV2" {
		return fail()
	}
	if _, err := current.authenticatedEnvelope(root, pin, now); err != nil {
		return fail()
	}
	h := &rotationPublishedHistory{}
	records := []any{&h.preparation, &h.prepared, &h.credentialIntent, &h.credentialResult, &h.publication, &h.result}
	for i, name := range rotationPreparationNames {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, rotationPreparationRecordLimit)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) || json.Unmarshal(raw, records[i]) != nil {
			return fail()
		}
		canonical, err := json.Marshal(records[i])
		if err != nil || !bytes.Equal(raw, canonical) {
			return fail()
		}
		h.files[i] = &enrollmentFileRecord{data: raw, identity: after}
	}
	p, prepared, ci, cr, pub, result := h.preparation, h.prepared, h.credentialIntent, h.credentialResult, h.publication, h.result
	if p.Schema != "HostApplicationRotationPrepareIntentV2" || prepared.Schema != "HostApplicationRotationPreparedV1" || ci.Schema != "HostApplicationRotationCredentialIntentV1" || cr.Schema != "HostApplicationRotationCredentialResultV1" || pub.Schema != "HostApplicationRotationPublicationIntentV1" || result.Schema != "HostApplicationRotationPublicationResultV1" {
		return fail()
	}
	// Validate the old signature at the recorded admission time only. This does
	// not extend that request's expiry or prove uninterrupted ownership since it.
	previous, err := VerifyApplicationRotationEnvelope(root, pin, p.RequestEnvelope, p.RecordedAt)
	rawRequest, marshalErr := json.Marshal(p.Request)
	oldReview, oldErr := json.Marshal(p.Request.Review)
	newReview, newErr := json.Marshal(current.request.Review)
	if err != nil || marshalErr != nil || oldErr != nil || newErr != nil || maintenanceDigest(rawRequest) != previous.SHA256() || !bytes.Equal(oldReview, newReview) || previous.binding != current.binding || current.request.IssuedAt.Before(previous.request.IssuedAt) {
		return fail()
	}
	for i, digest := range []string{prepared.IntentSHA256, ci.PreparedSHA256, cr.IntentSHA256, pub.CredentialProofSHA256, result.IntentSHA256} {
		if digest != maintenanceDigest(h.files[i].data) {
			return fail()
		}
	}
	last := previous.request.IssuedAt
	for _, at := range []time.Time{p.RecordedAt, prepared.RecordedAt, ci.RecordedAt, cr.RecordedAt, pub.StartedAt, result.RecordedAt} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(last) || at.After(now) {
			return fail()
		}
		last = at
	}
	if p.AuthorizationSHA256 != p.Request.Review.Observation.AuthorizationSHA256 || !hashPattern.MatchString(p.Intent.CredentialSHA256) || p.Intent.CredentialSHA256 == strings.Repeat("0", 64) || p.Intent.StartedAt.Location() != time.UTC || p.Intent.StartedAt.Before(previous.request.IssuedAt) || p.Intent.StartedAt.After(p.RecordedAt) || !rotationSameUser(p.Intent.Active, p.Desired.ActiveBefore) || !rotationSameUser(p.Intent.Standby, p.Desired.StandbyBefore) {
		return fail()
	}
	if !pub.StartedAt.Before(previous.request.ValidUntil) || prepared.Prepared.Intent != p.Intent || p.Intent.OperationID != p.Request.Review.OperationID || p.Desired.OperationID != p.Intent.OperationID || p.Desired.Active.Name != p.Request.Review.ActiveUser || p.Desired.Standby.Name != p.Request.Review.StandbyUser || !rotationPreparedMatches(prepared.Prepared, p.Desired, prepared.RecordedAt) || ci.User != p.Desired.Standby.Name || ci.CredentialSHA256 != p.Intent.CredentialSHA256 || !rotationCredentialProofMatches(cr.Proof, ci, p.Desired.Standby, cr.RecordedAt) {
		return fail()
	}
	matchedReview := false
	for _, pair := range p.Request.Review.Observation.Pairs {
		if pair.Profile != p.Request.Review.Profile {
			continue
		}
		active, standby := pair.A, pair.B
		if active.User != p.Request.Review.ActiveUser {
			active, standby = standby, active
		}
		matchedReview = rotationSameUser(active, p.Desired.ActiveBefore) && rotationSameUser(standby, p.Desired.StandbyBefore)
	}
	if !matchedReview {
		return fail()
	}
	desired, err := json.Marshal(p.Desired)
	if err != nil || maintenanceDigest(desired) != p.Intent.ConfigurationSHA256 || pub.RequestSHA256 != previous.SHA256() || pub.Parent != p.Request.Review.Secret || pub.PreviousVersion != p.ControllerEvidence.EnabledVersion || result.Version.SHA256 != pub.PayloadSHA256 || pub.PreviousVersion.Version == result.Version.Version {
		return fail()
	}
	if !rotationPublishedVersionMatches(result.Version, pub.Parent, p.Request.Review.Profile, p.Request.Review.Observation.Resources.ProjectNumber, pub.StartedAt, result.RecordedAt) || h.check(root) != nil {
		return fail()
	}
	return h, nil
}

func rotationPublishedVersionMatches(v EscrowVersionWrite, parent, profile, number string, after, now time.Time) bool {
	parts := strings.Split(parent, "/")
	if len(parts) != 4 || !validEscrowParent(parent, number) {
		return false
	}
	prefix := "projects/" + number + "/secrets/" + parts[3] + "/versions/"
	suffix := strings.TrimPrefix(v.Version, prefix)
	n, err := strconv.ParseUint(suffix, 10, 64)
	return strings.HasPrefix(v.Version, prefix) && err == nil && n > 0 && strconv.FormatUint(n, 10) == suffix && v.Key == "app-"+profile && hashPattern.MatchString(v.SHA256) && v.SHA256 != strings.Repeat("0", 64) && v.AddedAt.Location() == time.UTC && !v.AddedAt.Before(after) && !v.AddedAt.After(now) && len(v.Etag) >= 3 && len(v.Etag) <= 256 && v.Etag[0] == '"' && v.Etag[len(v.Etag)-1] == '"' && !strings.ContainsAny(v.Etag, "\r\n\t")
}

// ApplicationRotationPublicationObservation binds a saved publication candidate
// to a fresh, original-user inspection. Version fields remain journal evidence:
// the controller must independently observe both exact versions and effective
// access. This report does not prove consumer convergence or permit retirement.
type ApplicationRotationPublicationObservation struct {
	Schema            string                      `json:"schema"`
	RequestSHA256     string                      `json:"requestSHA256"`
	PublicationSHA256 string                      `json:"publicationSHA256"`
	PreviousVersion   EscrowVersionWrite          `json:"previousVersion"`
	PublishedVersion  EscrowVersionWrite          `json:"publishedVersion"`
	Users             ApplicationUsersObservation `json:"users"`
}

// ObservePublication can run in a newly authenticated session after publication.
// It does not restore the prior mutation handle or treat an expired historical
// request as fresh authority. No password, provider or journal write is available.
func (s *ApplicationRotationCustody) ObservePublication(ctx context.Context) (ApplicationRotationPublicationObservation, error) {
	if s == nil {
		return ApplicationRotationPublicationObservation{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observePublication(ctx)
}

// Caller holds mu; handover brackets two native reads under the same custody.
func (s *ApplicationRotationCustody) observePublication(ctx context.Context) (ApplicationRotationPublicationObservation, error) {
	fail := func() (ApplicationRotationPublicationObservation, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationRotationPublicationObservation{}, ErrApplicationRotationRequest
	}
	if s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	h, err := loadRotationPublishedHistory(s.root, s.pin, s.request, walltime.Now())
	if err != nil || h.preparation.AuthorizationSHA256 != s.native.proof.SHA256() || !h.matchesOriginal(s.history) {
		return fail()
	}
	bounded, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	d, err := openEnrolledDatabase(bounded, s.root, s.native.releaseKey, s.native.version, s.pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	if d.proof.SHA256() != s.native.proof.SHA256() {
		return fail()
	}
	pairs, earliest, err := readApplicationPairs(bounded, s.history, d.id, d.ca, d.password, hostmongo.ObserveApplicationUser, hostmongo.ObserveApplicationConnections, walltime.Now)
	if err != nil || !h.matchesPairs(pairs, s.request.request.Review.Profile) {
		return fail()
	}
	after, err := d.after(bounded)
	if err != nil || h.check(s.root) != nil || s.revalidate(bounded, s.request) != nil || h.check(s.root) != nil {
		return fail()
	}
	now := walltime.Now()
	until := earliest.Add(time.Minute)
	for _, deadline := range []time.Time{s.request.request.ValidUntil, s.owner.validUntil, d.before.ValidUntil, after.ValidUntil, now.Add(30 * time.Second)} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	if bounded.Err() != nil || earliest.Before(d.before.ObservedAt) || after.ObservedAt.Before(pairs[len(pairs)-1].B.ObservedAt) || after.ObservedAt.After(now) || !now.Before(until) {
		return fail()
	}
	s.clearRecoveryEvidence()
	return ApplicationRotationPublicationObservation{Schema: "HostApplicationRotationPublicationObservationV1", RequestSHA256: s.request.SHA256(), PublicationSHA256: maintenanceDigest(h.files[5].data), PreviousVersion: h.publication.PreviousVersion, PublishedVersion: h.result.Version, Users: ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: d.proof.SHA256(), ConfigurationSHA256: s.history.desired.SHA256(), OriginalReceiptSHA256: s.history.digest, Resources: d.proof.Configuration().Resources, Pairs: pairs, ObservedAt: now, ValidUntil: until}}, nil
}

func (h *rotationPublishedHistory) matchesPairs(pairs []ApplicationPairObservation, profile string) bool {
	if h == nil {
		return false
	}
	selected := 0
	for _, pair := range pairs {
		if pair.Profile != profile {
			continue
		}
		selected++
		active, standby := pair.A, pair.B
		if active.User != h.preparation.Desired.Active.Name {
			active, standby = standby, active
		}
		if !rotationSameUser(active, h.preparation.Desired.ActiveBefore) || !rotationSameUser(standby, h.prepared.Prepared.Standby) {
			return false
		}
	}
	return selected == 1
}

func (h *rotationPublishedHistory) matchesOriginal(original applicationAccessHistory) bool {
	if h == nil || original.digest != h.preparation.Request.Review.Observation.OriginalReceiptSHA256 || original.desired.SHA256() != h.preparation.Request.Review.Observation.ConfigurationSHA256 {
		return false
	}
	for i, profile := range original.desired.Profiles() {
		if profile.Name != h.preparation.Request.Review.Profile {
			continue
		}
		if i >= len(original.receipt.Profiles) {
			return false
		}
		receipt := original.receipt.Profiles[i]
		return receipt.Profile == profile.Name && profile.Secret == h.publication.Parent && h.publication.PreviousVersion == receipt.Secret && h.preparation.Desired.Active.Name == profile.User && h.preparation.Desired.Standby.Name == profile.StandbyUser && h.preparation.Desired.ActiveBefore.UserID == receipt.Identity.UserID && h.prepared.Prepared.Standby.UserID == receipt.Standby.UserID
	}
	return false
}

// MatchesOriginal checks a received read report against independent original
// history and the current request. It authenticates neither a transport nor
// provider versions, and it does not establish continuous ownership or cutover.
func (o ApplicationRotationPublicationObservation) MatchesOriginal(request ParsedApplicationRotationRequest, proof *SignedBootAuthorization, desired host.AccessConfiguration, original AccessReceipt, started, completed, now time.Time) bool {
	if !request.fresh(now) || request.request.Review.Schema != "ApplicationRotationReviewV2" || o.Schema != "HostApplicationRotationPublicationObservationV1" || o.RequestSHA256 != request.SHA256() || !hashPattern.MatchString(o.PublicationSHA256) || o.PublicationSHA256 == strings.Repeat("0", 64) || completed.IsZero() || completed.Location() != time.UTC || completed.Before(started) || completed.After(now) || o.Users.ObservedAt.After(completed) || o.Users.ValidUntil.After(request.request.ValidUntil) || !o.Users.MatchesOriginal(proof, desired, original, started, now) {
		return false
	}
	review := request.request.Review
	if o.Users.AuthorizationSHA256 != review.Observation.AuthorizationSHA256 || o.Users.OriginalReceiptSHA256 != review.Observation.OriginalReceiptSHA256 || o.Users.ConfigurationSHA256 != review.Observation.ConfigurationSHA256 || o.Users.Resources != review.Observation.Resources || o.PreviousVersion.Version == o.PublishedVersion.Version || !rotationPublishedVersionMatches(o.PublishedVersion, review.Secret, review.Profile, o.Users.Resources.ProjectNumber, review.CreatedAt, o.Users.ObservedAt) {
		return false
	}
	for i, profile := range desired.Profiles() {
		if profile.Name != review.Profile {
			continue
		}
		if i >= len(review.Observation.Pairs) || review.Observation.Pairs[i].Profile != profile.Name {
			return false
		}
		pair := o.Users.Pairs[i]
		return rotationSameUser(pair.A, review.Observation.Pairs[i].A) && profile.User == review.ActiveUser && profile.StandbyUser == review.StandbyUser && profile.Secret == review.Secret && o.PreviousVersion == original.Profiles[i].Secret && pair.A.State == "active" && pair.B.State == "active"
	}
	return false
}
