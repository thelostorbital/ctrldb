// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// MatchesOriginal verifies preparation evidence against independently retained
// provisioning authority and access history. Inputs must not be reconstructed
// from the response. The intent hash references the host's durable signed wrapper;
// all three subsequent record hashes are recomputed. This grants no authority.
func (r ApplicationRotationPreparationResult) MatchesOriginal(request ParsedApplicationRotationRequest, proof *SignedBootAuthorization, access host.AccessConfiguration, original AccessReceipt, started, completed, now time.Time) bool {
	if proof == nil || r.Schema != "HostApplicationRotationPreparationResultV1" || r.RequestSHA256 != request.SHA256() || !request.fresh(now) {
		return false
	}
	previous := request.request.IssuedAt
	for _, at := range []time.Time{started, r.Prepared.Intent.StartedAt, r.IntentRecordedAt, r.Prepared.Standby.ObservedAt, r.PreparedRecordedAt, r.CredentialIntentRecordedAt, r.Proof.ObservedAt, r.RecordedAt, completed, now} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(previous) {
			return false
		}
		previous = at
	}
	for _, digest := range []string{r.IntentSHA256, r.PreparedSHA256, r.CredentialIntentSHA256, r.CredentialResultSHA256, r.Prepared.Intent.CredentialSHA256} {
		if !hashPattern.MatchString(digest) || strings.Trim(digest, "0") == "" {
			return false
		}
	}
	review := request.request.Review
	c := proof.Configuration()
	if review.ApplyOperationID != proof.grant.OperationID || review.Environment != c.Control.Environment || !review.Observation.MatchesOriginal(proof, access, original, review.CreatedAt.Add(-time.Minute), review.CreatedAt) {
		return false
	}
	rawOriginal, err := json.Marshal(original)
	if err != nil {
		return false
	}
	history := applicationAccessHistory{desired: access, receipt: original, digest: maintenanceDigest(rawOriginal)}
	expected, err := rotationPreparationTargets(history, review)
	if err != nil {
		return false
	}
	// Native reads may advance timestamps, but cannot change the approved users.
	for _, pair := range [][2]time.Time{{r.Desired.ActiveBefore.ObservedAt, expected.ActiveBefore.ObservedAt}, {r.Desired.StandbyBefore.ObservedAt, expected.StandbyBefore.ObservedAt}} {
		if pair[0].IsZero() || pair[0].Location() != time.UTC || pair[0].Before(started) || pair[0].Before(pair[1]) || pair[0].After(r.Prepared.Intent.StartedAt) {
			return false
		}
	}
	expected.ActiveBefore.ObservedAt = r.Desired.ActiveBefore.ObservedAt
	expected.StandbyBefore.ObservedAt = r.Desired.StandbyBefore.ObservedAt
	expectedRaw, err := json.Marshal(expected)
	actualRaw, actualErr := json.Marshal(r.Desired)
	if err != nil || actualErr != nil || !bytes.Equal(expectedRaw, actualRaw) || expected.ActiveBefore.State != "active" || expected.StandbyBefore.State != "authorizationLocked" {
		return false
	}
	i := r.Prepared.Intent
	b := i.AdministrativeBoundary
	if i.OperationID != review.OperationID || i.ConfigurationSHA256 != maintenanceDigest(actualRaw) || i.ReplicaSet != c.ReplicaSet || i.MemberDNS != c.MemberDNS || !rotationSameUser(i.Active, expected.ActiveBefore) || !rotationSameUser(i.Standby, expected.StandbyBefore) {
		return false
	}
	for _, pair := range [][2]time.Time{{i.Active.ObservedAt, expected.ActiveBefore.ObservedAt}, {i.Standby.ObservedAt, expected.StandbyBefore.ObservedAt}} {
		if pair[0].IsZero() || pair[0].Location() != time.UTC || pair[0].Before(pair[1]) || pair[0].After(i.StartedAt) {
			return false
		}
	}
	if b.Schema != "HostApplicationAdministrativeBoundaryV1" || b.OperationID != proof.grant.OperationID || b.ReplicaSet != c.ReplicaSet || b.Node != c.MemberDNS || !hashPattern.MatchString(b.InventorySHA256) || strings.Trim(b.InventorySHA256, "0") == "" || b.ObservedAt.IsZero() || b.ObservedAt.Location() != time.UTC || b.ValidUntil.Location() != time.UTC || b.ObservedAt.Before(started) || b.ObservedAt.After(i.StartedAt) || !r.IntentRecordedAt.Before(b.ValidUntil) || b.ValidUntil.After(b.ObservedAt.Add(30*time.Second)) || !rotationPreparedMatches(r.Prepared, expected, completed) {
		return false
	}
	prepared := rotationPreparedRecord{"HostApplicationRotationPreparedV1", r.IntentSHA256, r.Prepared, r.PreparedRecordedAt}
	credentialIntent := rotationCredentialIntentRecord{"HostApplicationRotationCredentialIntentV1", r.PreparedSHA256, expected.Standby.Name, c.PrivateAddress, i.CredentialSHA256, r.CredentialIntentRecordedAt}
	credentialResult := rotationCredentialResultRecord{"HostApplicationRotationCredentialResultV1", r.CredentialIntentSHA256, r.Proof, r.RecordedAt}
	if !rotationCredentialProofMatches(r.Proof, credentialIntent, expected.Standby, completed) {
		return false
	}
	for _, pair := range []struct {
		value  any
		digest string
	}{{prepared, r.PreparedSHA256}, {credentialIntent, r.CredentialIntentSHA256}, {credentialResult, r.CredentialResultSHA256}} {
		raw, err := json.Marshal(pair.value)
		if err != nil || maintenanceDigest(raw) != pair.digest {
			return false
		}
	}
	return true
}
