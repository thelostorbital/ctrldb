// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// ApplicationRotationPreparationResult is evidence of preparation and credential
// verification. It contains no credential and cannot reconstruct native custody.
type ApplicationRotationPreparationResult struct {
	Schema                     string                                   `json:"schema"`
	RequestSHA256              string                                   `json:"requestSHA256"`
	Desired                    hostmongo.ApplicationRotationPreparation `json:"desired"`
	Prepared                   hostmongo.ApplicationRotationPrepared    `json:"prepared"`
	Proof                      hostmongo.ApplicationAccessProof         `json:"proof"`
	IntentSHA256               string                                   `json:"intentSHA256"`
	PreparedSHA256             string                                   `json:"preparedSHA256"`
	CredentialIntentSHA256     string                                   `json:"credentialIntentSHA256"`
	CredentialResultSHA256     string                                   `json:"credentialResultSHA256"`
	IntentRecordedAt           time.Time                                `json:"intentRecordedAt"`
	PreparedRecordedAt         time.Time                                `json:"preparedRecordedAt"`
	CredentialIntentRecordedAt time.Time                                `json:"credentialIntentRecordedAt"`
	RecordedAt                 time.Time                                `json:"recordedAt"`
}

// completedResult runs under session.mu after native authority revalidation.
// Reading a journal from disk never supplies the retained state required here.
func (p *rotationPreparationState) completedResult(root *os.Root, request ParsedApplicationRotationRequest, address string, now time.Time) (ApplicationRotationPreparationResult, error) {
	fail := func() (ApplicationRotationPreparationResult, error) {
		return ApplicationRotationPreparationResult{}, ErrApplicationRotationRequest
	}
	if p == nil || p.intent == nil || p.prepared == nil || p.publicationAttempted || p.files[3] == nil || p.files[4] != nil || now.IsZero() || now.Location() != time.UTC || !request.fresh(now) || request.SHA256() != p.requestSHA256 || address == "" || p.check(root) != nil {
		return fail()
	}
	var intent rotationPrepareIntentRecord
	var prepared rotationPreparedRecord
	var credentialIntent rotationCredentialIntentRecord
	var credentialResult rotationCredentialResultRecord
	if !decodeAutomationRecord(p.files[0].data, &intent) || !decodeAutomationRecord(p.files[1].data, &prepared) || !decodeAutomationRecord(p.files[2].data, &credentialIntent) || !decodeAutomationRecord(p.files[3].data, &credentialResult) {
		return fail()
	}
	desired, err := json.Marshal(p.desired)
	recordedDesired, desiredErr := json.Marshal(intent.Desired)
	recordedRequest, requestErr := json.Marshal(intent.Request)
	if err != nil || desiredErr != nil || requestErr != nil || !bytes.Equal(desired, recordedDesired) || maintenanceDigest(desired) != p.configurationSHA256 || maintenanceDigest(recordedRequest) != p.requestSHA256 {
		return fail()
	}
	if intent.Schema != "HostApplicationRotationPrepareIntentV2" || intent.Intent != *p.intent || prepared.Schema != "HostApplicationRotationPreparedV1" || prepared.IntentSHA256 != maintenanceDigest(p.files[0].data) || prepared.Prepared != *p.prepared || prepared.Prepared.Intent != intent.Intent || intent.Intent.ConfigurationSHA256 != p.configurationSHA256 || intent.Intent.CredentialSHA256 != p.credentialSHA256 || !rotationPreparedMatches(prepared.Prepared, intent.Desired, now) {
		return fail()
	}
	if credentialIntent.Schema != "HostApplicationRotationCredentialIntentV1" || credentialIntent.PreparedSHA256 != maintenanceDigest(p.files[1].data) || credentialIntent.CredentialSHA256 != p.credentialSHA256 || credentialIntent.Address != address || credentialResult.Schema != "HostApplicationRotationCredentialResultV1" || credentialResult.IntentSHA256 != maintenanceDigest(p.files[2].data) || !rotationCredentialProofMatches(credentialResult.Proof, credentialIntent, intent.Desired.Standby, now) {
		return fail()
	}
	previous := request.request.IssuedAt
	for _, stamp := range []time.Time{p.started, intent.Intent.StartedAt, intent.RecordedAt, prepared.Prepared.Standby.ObservedAt, prepared.RecordedAt, credentialIntent.RecordedAt, credentialResult.Proof.ObservedAt, credentialResult.RecordedAt, now} {
		if stamp.IsZero() || stamp.Location() != time.UTC || stamp.Before(previous) {
			return fail()
		}
		previous = stamp
	}
	// Decoded records own their slices; the returned inventory cannot mutate p.
	return ApplicationRotationPreparationResult{
		Schema: "HostApplicationRotationPreparationResultV1", RequestSHA256: p.requestSHA256,
		Desired: intent.Desired, Prepared: prepared.Prepared, Proof: credentialResult.Proof,
		IntentSHA256: maintenanceDigest(p.files[0].data), PreparedSHA256: maintenanceDigest(p.files[1].data),
		CredentialIntentSHA256: maintenanceDigest(p.files[2].data), CredentialResultSHA256: maintenanceDigest(p.files[3].data),
		IntentRecordedAt: intent.RecordedAt, PreparedRecordedAt: prepared.RecordedAt,
		CredentialIntentRecordedAt: credentialIntent.RecordedAt, RecordedAt: credentialResult.RecordedAt,
	}, nil
}
