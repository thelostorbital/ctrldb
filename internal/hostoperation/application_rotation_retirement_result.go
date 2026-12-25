// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// ApplicationRotationRetirementResult reports immediate database retirement.
// It does not attest secret disablement, application health, or completion of
// rotation, and cannot restore native custody from saved records.
type ApplicationRotationRetirementResult struct {
	Schema              string                                  `json:"schema"`
	RequestSHA256       string                                  `json:"requestSHA256"`
	AuthorizationSHA256 string                                  `json:"authorizationSHA256"`
	EvidenceSHA256      string                                  `json:"evidenceSHA256"`
	HandoverSHA256      string                                  `json:"handoverSHA256"`
	Desired             hostmongo.ApplicationRotationRetirement `json:"desired"`
	Retired             hostmongo.ApplicationRotationRetired    `json:"retired"`
	IntentSHA256        string                                  `json:"intentSHA256"`
	RetiredSHA256       string                                  `json:"retiredSHA256"`
	StartedAt           time.Time                               `json:"startedAt"`
	IntentRecordedAt    time.Time                               `json:"intentRecordedAt"`
	RecordedAt          time.Time                               `json:"recordedAt"`
}

// MatchesOriginal requires independently authenticated original history,
// handover, recovery, and retirement evidence. None may come from this response.
// The intent hash identifies the native signed-wrapper journal; the result hash
// is recomputed, and database semantics are checked independently of both hashes.
func (r ApplicationRotationRetirementResult) MatchesOriginal(request ParsedApplicationRotationRequest, proof *SignedBootAuthorization, access host.AccessConfiguration, original AccessReceipt, recovery ApplicationRotationRecoveryObservation, storage host.PBMStorageConfiguration, evidence ApplicationRotationRetirementEvidence, handover ApplicationRotationHandoverObservation, started, completed, now time.Time) bool {
	review := request.request.Review
	if proof == nil || !request.fresh(now) || review.Schema != "ApplicationRotationReviewV2" || review.Lifecycle == nil || review.Lifecycle.RetirementMode != "lock-now" || review.Lifecycle.GraceHours != 0 || r.Schema != "HostApplicationRotationRetirementReceiptV2" || r.RequestSHA256 != request.SHA256() || r.AuthorizationSHA256 != proof.SHA256() || review.ApplyOperationID != proof.grant.OperationID || review.Environment != proof.Configuration().Control.Environment || r.HandoverSHA256 != handover.SHA256() || !evidence.MatchesHandover(request, recovery, storage, access, original, handover, now) {
		return false
	}
	evidenceRaw, err := json.Marshal(evidence)
	if err != nil || r.EvidenceSHA256 != maintenanceDigest(evidenceRaw) || !review.Observation.MatchesOriginal(proof, access, original, review.CreatedAt.Add(-time.Minute), review.CreatedAt) {
		return false
	}
	for _, digest := range []string{r.IntentSHA256, r.RetiredSHA256} {
		if !hashPattern.MatchString(digest) || strings.Trim(digest, "0") == "" {
			return false
		}
	}
	last := evidence.IssuedAt
	for _, at := range []time.Time{started, r.StartedAt, r.Retired.Intent.StartedAt, r.IntentRecordedAt, r.Retired.Old.ObservedAt, r.Retired.New.ObservedAt, r.Retired.PostWrite.Primary.ObservedAt, r.RecordedAt, completed, now} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(last) {
			return false
		}
		last = at
	}
	originalRaw, err := json.Marshal(original)
	if err != nil {
		return false
	}
	history := applicationAccessHistory{desired: access, receipt: original, digest: maintenanceDigest(originalRaw)}
	expected, err := rotationRetirementTargets(history, request, handover)
	if err != nil {
		return false
	}
	for _, pair := range [][2]time.Time{{r.Desired.OldBefore.ObservedAt, expected.OldBefore.ObservedAt}, {r.Desired.NewBefore.ObservedAt, expected.NewBefore.ObservedAt}} {
		if pair[0].IsZero() || pair[0].Location() != time.UTC || pair[0].Before(pair[1]) || pair[0].Before(r.StartedAt) || pair[0].After(r.Retired.Intent.StartedAt) {
			return false
		}
	}
	expected.OldBefore.ObservedAt = r.Desired.OldBefore.ObservedAt
	expected.NewBefore.ObservedAt = r.Desired.NewBefore.ObservedAt
	expectedRaw, err := json.Marshal(expected)
	desiredRaw, desiredErr := json.Marshal(r.Desired)
	if err != nil || desiredErr != nil || !bytes.Equal(expectedRaw, desiredRaw) || !rotationRetiredMatches(r.Retired, expected, now) {
		return false
	}
	c, i := proof.Configuration(), r.Retired.Intent
	b := i.AdministrativeBoundary
	if i.OperationID != review.OperationID || i.ConfigurationSHA256 != maintenanceDigest(desiredRaw) || i.ReplicaSet != c.ReplicaSet || i.MemberDNS != c.MemberDNS || i.Mode != "lock-now" || i.LockAfter.Location() != time.UTC || !i.LockAfter.Equal(i.StartedAt.Truncate(time.Millisecond)) || !rotationSameUser(i.Old, expected.OldBefore) || !rotationSameUser(i.New, expected.NewBefore) {
		return false
	}
	for _, pair := range [][2]time.Time{{i.Old.ObservedAt, expected.OldBefore.ObservedAt}, {i.New.ObservedAt, expected.NewBefore.ObservedAt}} {
		if pair[0].IsZero() || pair[0].Location() != time.UTC || pair[0].Before(pair[1]) || pair[0].After(i.StartedAt) {
			return false
		}
	}
	if b.Schema != "HostApplicationAdministrativeBoundaryV1" || b.OperationID != proof.grant.OperationID || b.ReplicaSet != c.ReplicaSet || b.Node != c.MemberDNS || !hashPattern.MatchString(b.InventorySHA256) || strings.Trim(b.InventorySHA256, "0") == "" || b.ObservedAt.IsZero() || b.ObservedAt.Location() != time.UTC || b.ValidUntil.Location() != time.UTC || b.ObservedAt.Before(r.StartedAt) || b.ObservedAt.After(i.StartedAt) || !now.Before(b.ValidUntil) || b.ValidUntil.After(b.ObservedAt.Add(30*time.Second)) {
		return false
	}
	for index, connections := range []hostmongo.ApplicationConnections{i.OldConnections, i.NewConnections} {
		user := expected.Old.Name
		if index == 1 {
			user = expected.New.Name
		}
		if connections.ReplicaSet != c.ReplicaSet || connections.Node != c.MemberDNS || connections.User != user || connections.AuthDB != "admin" || connections.Active < 0 || connections.Idle < 0 || connections.StartedAt.Location() != time.UTC || connections.ObservedAt.Location() != time.UTC || connections.StartedAt.Before(r.StartedAt) || connections.ObservedAt.Before(connections.StartedAt) || connections.ObservedAt.After(i.StartedAt) || index == 0 && (connections.Active != 0 || connections.Idle != 0) || index == 1 && connections.Active == 0 && connections.Idle == 0 && !expected.AllowIdle {
			return false
		}
	}
	result := rotationRetiredRecord{"HostApplicationRotationRetiredV2", r.IntentSHA256, r.Retired, r.RecordedAt}
	raw, err := json.Marshal(result)
	return err == nil && maintenanceDigest(raw) == r.RetiredSHA256
}

// completedRetirement reads only records pinned by the current native session.
// The caller holds session.mu and revalidates native authority before and after.
func (p *rotationRetirementState) completedRetirement(root *os.Root, pin string, request ParsedApplicationRotationRequest, evidence ApplicationRotationRetirementEvidence, handover ApplicationRotationHandoverObservation, now time.Time) (ApplicationRotationRetirementResult, error) {
	fail := func() (ApplicationRotationRetirementResult, error) {
		return ApplicationRotationRetirementResult{}, ErrApplicationRotationRequest
	}
	if p == nil || p.intent == nil || p.retired == nil || p.files[1] == nil || p.requestSHA256 != request.SHA256() || !request.fresh(now) || p.check(root) != nil {
		return fail()
	}
	var intent rotationRetirementIntentRecord
	var retired rotationRetiredRecord
	if !decodeAutomationRecord(p.files[0].data, &intent) || !decodeAutomationRecord(p.files[1].data, &retired) || intent.Schema != "HostApplicationRotationRetirementIntentV1" || retired.Schema != "HostApplicationRotationRetiredV2" || intent.Intent != *p.intent || retired.Retired != *p.retired || retired.Retired.Intent != intent.Intent || retired.IntentSHA256 != maintenanceDigest(p.files[0].data) || intent.Handover.SHA256() != handover.SHA256() || intent.Recovery.SHA256() != evidence.RecoverySHA256 {
		return fail()
	}
	verifiedRequest, requestErr := VerifyApplicationRotationEnvelope(root, pin, intent.RequestEnvelope, now)
	verifiedEvidence, evidenceErr := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, intent.EvidenceEnvelope)
	if requestErr != nil || evidenceErr != nil || verifiedRequest.SHA256() != request.SHA256() || verifiedEvidence.value != evidence || !validBootNumber(intent.OwnerGeneration) || !hashPattern.MatchString(intent.OwnerSHA256) || strings.Trim(intent.OwnerSHA256, "0") == "" {
		return fail()
	}
	evidenceRaw, err := json.Marshal(evidence)
	desiredRaw, desiredErr := json.Marshal(p.desired)
	intentDesired, intentErr := json.Marshal(intent.Desired)
	if err != nil || desiredErr != nil || intentErr != nil || !bytes.Equal(desiredRaw, intentDesired) || maintenanceDigest(desiredRaw) != p.configurationSHA256 || intent.Intent.ConfigurationSHA256 != p.configurationSHA256 || !rotationRetiredMatches(retired.Retired, intent.Desired, now) {
		return fail()
	}
	return ApplicationRotationRetirementResult{
		Schema: "HostApplicationRotationRetirementReceiptV2", RequestSHA256: p.requestSHA256,
		AuthorizationSHA256: intent.AuthorizationSHA256, EvidenceSHA256: maintenanceDigest(evidenceRaw), HandoverSHA256: intent.Handover.SHA256(),
		Desired: intent.Desired, Retired: retired.Retired, IntentSHA256: retired.IntentSHA256, RetiredSHA256: maintenanceDigest(p.files[1].data),
		StartedAt: p.started, IntentRecordedAt: intent.RecordedAt, RecordedAt: retired.RecordedAt,
	}, nil
}
