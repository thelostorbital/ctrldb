// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

// ApplicationRotationPublicationResult links the durable publication records to
// an independently retained preparation receipt. It contains no credential and
// supplies neither provider readback nor authority to restart or retire users.
type ApplicationRotationPublicationResult struct {
	Schema                string             `json:"schema"`
	RequestSHA256         string             `json:"requestSHA256"`
	CredentialProofSHA256 string             `json:"credentialProofSHA256"`
	PreviousVersion       EscrowVersionWrite `json:"previousVersion"`
	PublishedVersion      EscrowVersionWrite `json:"publishedVersion"`
	IntentSHA256          string             `json:"intentSHA256"`
	PublicationSHA256     string             `json:"publicationSHA256"`
	StartedAt             time.Time          `json:"startedAt"`
	RecordedAt            time.Time          `json:"recordedAt"`
}

// MatchesPreparation requires a preparation receipt already verified against
// original provisioning history, and the independently retained prior version.
// Never construct either input from this response. The exact signed request must
// remain unchanged between preparation and publication.
func (r ApplicationRotationPublicationResult) MatchesPreparation(request ParsedApplicationRotationRequest, preparation ApplicationRotationPreparationResult, previous EscrowVersionWrite, started, completed, now time.Time) bool {
	review := request.request.Review
	if !request.fresh(now) || review.Schema != "ApplicationRotationReviewV2" || r.Schema != "HostApplicationRotationPublicationReceiptV1" || preparation.Schema != "HostApplicationRotationPreparationResultV1" || preparation.RequestSHA256 != request.SHA256() || r.RequestSHA256 != request.SHA256() || r.CredentialProofSHA256 != preparation.CredentialResultSHA256 || !hashPattern.MatchString(r.CredentialProofSHA256) || strings.Trim(r.CredentialProofSHA256, "0") == "" || r.PreviousVersion != previous || previous.Version == r.PublishedVersion.Version {
		return false
	}
	last := request.request.IssuedAt
	for _, at := range []time.Time{preparation.RecordedAt, started, r.StartedAt, r.PublishedVersion.AddedAt, r.RecordedAt, completed, now} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(last) {
			return false
		}
		last = at
	}
	if !rotationPublishedVersionMatches(previous, review.Secret, review.Profile, review.Observation.Resources.ProjectNumber, time.Time{}, started) || !rotationPublishedVersionMatches(r.PublishedVersion, review.Secret, review.Profile, review.Observation.Resources.ProjectNumber, r.StartedAt, r.RecordedAt) {
		return false
	}
	intent := rotationPublicationIntent{"HostApplicationRotationPublicationIntentV1", r.RequestSHA256, r.CredentialProofSHA256, previous, review.Secret, r.PublishedVersion.SHA256, r.StartedAt}
	result := rotationPublicationResult{"HostApplicationRotationPublicationResultV1", r.IntentSHA256, r.PublishedVersion, r.RecordedAt}
	for _, pair := range []struct {
		value  any
		digest string
	}{{intent, r.IntentSHA256}, {result, r.PublicationSHA256}} {
		raw, err := json.Marshal(pair.value)
		if err != nil || maintenanceDigest(raw) != pair.digest {
			return false
		}
	}
	return true
}

// completedPublication runs with session.mu held. It reads only the records
// pinned by this session; loading files cannot reconstruct mutation custody.
func (p *rotationPreparationState) completedPublication(root *os.Root, request ParsedApplicationRotationRequest, preparation ApplicationRotationPreparationResult, previous EscrowVersionWrite, started, now time.Time) (ApplicationRotationPublicationResult, error) {
	fail := func() (ApplicationRotationPublicationResult, error) {
		return ApplicationRotationPublicationResult{}, ErrApplicationRotationRequest
	}
	if p == nil || !p.publicationAttempted || p.requestSHA256 != request.SHA256() || p.files[3] == nil || p.files[4] == nil || p.files[5] == nil || preparation.CredentialResultSHA256 != maintenanceDigest(p.files[3].data) || p.check(root) != nil {
		return fail()
	}
	var intent rotationPublicationIntent
	var result rotationPublicationResult
	if !decodeAutomationRecord(p.files[4].data, &intent) || !decodeAutomationRecord(p.files[5].data, &result) || intent.Schema != "HostApplicationRotationPublicationIntentV1" || result.Schema != "HostApplicationRotationPublicationResultV1" || intent.Parent != request.request.Review.Secret || intent.PayloadSHA256 != result.Version.SHA256 || result.IntentSHA256 != maintenanceDigest(p.files[4].data) {
		return fail()
	}
	r := ApplicationRotationPublicationResult{"HostApplicationRotationPublicationReceiptV1", intent.RequestSHA256, intent.CredentialProofSHA256, intent.PreviousVersion, result.Version, result.IntentSHA256, maintenanceDigest(p.files[5].data), intent.StartedAt, result.RecordedAt}
	if !r.MatchesPreparation(request, preparation, previous, started, now, now) {
		return fail()
	}
	return r, nil
}
