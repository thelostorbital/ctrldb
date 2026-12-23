// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const applicationRotationRetirementEvidenceDomain = "CtrlDB Host Application Rotation Retirement Evidence V1\n"
const MaxApplicationRotationRetirementEvidenceBytes = 32 << 10

// ApplicationRotationRetirementEvidence binds fresh two-version provider reads
// and recovery bytes to a previously authenticated handover in the same request.
// It is read evidence only; retirement additionally requires native mutation
// custody, current users/connections, durable intent and any grace delegation.
type ApplicationRotationRetirementEvidence struct {
	Schema                  string                        `json:"schema"`
	RequestSHA256           string                        `json:"requestSHA256"`
	RecoverySHA256          string                        `json:"recoverySHA256"`
	SecretStateSHA256       string                        `json:"secretStateSHA256"`
	SecretObservationSHA256 string                        `json:"secretObservationSHA256"`
	SecretAccessSHA256      string                        `json:"secretAccessSHA256"`
	HandoverSHA256          string                        `json:"handoverSHA256"`
	PublicationSHA256       string                        `json:"publicationSHA256"`
	PreviousVersion         EscrowVersionWrite            `json:"previousVersion"`
	PublishedVersion        EscrowVersionWrite            `json:"publishedVersion"`
	SecretObservedAt        time.Time                     `json:"secretObservedAt"`
	SecretValidUntil        time.Time                     `json:"secretValidUntil"`
	WindowEndBytes          PITRWindowEndByteVerification `json:"windowEndBytes"`
	IssuedAt                time.Time                     `json:"issuedAt"`
	ValidUntil              time.Time                     `json:"validUntil"`
}

type ApplicationRotationRetirementEvidenceEnvelope struct {
	Schema    string          `json:"schema"`
	Evidence  json.RawMessage `json:"evidence"`
	Signature []byte          `json:"signature"`
}

type applicationRotationRetirementEvidence struct {
	value  ApplicationRotationRetirementEvidence
	digest string
	signed []byte
}

func (o ApplicationRotationHandoverObservation) SHA256() string {
	raw, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return maintenanceDigest(raw)
}

func ApplicationRotationRetirementEvidenceSigningBytes(raw []byte) []byte {
	return append([]byte(applicationRotationRetirementEvidenceDomain), raw...)
}

// MatchesHandover checks draft consistency. The caller must independently
// authenticate original history, retained handover, recovery and provider reads;
// this comparison cannot restore custody from a public report.
func (v ApplicationRotationRetirementEvidence) MatchesHandover(request ParsedApplicationRotationRequest, recovery ApplicationRotationRecoveryObservation, storage host.PBMStorageConfiguration, access host.AccessConfiguration, receipt AccessReceipt, handover ApplicationRotationHandoverObservation, now time.Time) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	original, err := json.Marshal(receipt)
	if err != nil {
		return false
	}
	history := applicationAccessHistory{desired: access, receipt: receipt, digest: maintenanceDigest(original)}
	return (applicationRotationRetirementEvidence{value: v, digest: maintenanceDigest(raw)}).matches(request, recovery, storage, history, handover, now)
}

func verifyApplicationRotationRetirementEvidenceEnvelope(root *os.Root, pin string, raw []byte) (applicationRotationRetirementEvidence, error) {
	fail := func() (applicationRotationRetirementEvidence, error) {
		return applicationRotationRetirementEvidence{}, ErrApplicationRotationRequest
	}
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxApplicationRotationRetirementEvidenceBytes {
		return fail()
	}
	var envelope ApplicationRotationRetirementEvidenceEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostApplicationRotationRetirementEvidenceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
		return fail()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fail()
	}
	sum := sha256.Sum256(key)
	if hex.EncodeToString(sum[:]) != pin || !ed25519.Verify(ed25519.PublicKey(key), ApplicationRotationRetirementEvidenceSigningBytes(envelope.Evidence), envelope.Signature) {
		return fail()
	}
	var evidence ApplicationRotationRetirementEvidence
	if json.Unmarshal(envelope.Evidence, &evidence) != nil {
		return fail()
	}
	canonical, err = json.Marshal(evidence)
	if err != nil || !bytes.Equal(envelope.Evidence, canonical) || evidence.Schema != "HostApplicationRotationRetirementEvidenceV1" {
		return fail()
	}
	return applicationRotationRetirementEvidence{value: evidence, digest: maintenanceDigest(canonical), signed: bytes.Clone(raw)}, nil
}

// matches checks an authenticated statement against values retained by this
// exact host session, never values rehydrated from the incoming document.
func (e applicationRotationRetirementEvidence) matches(request ParsedApplicationRotationRequest, recovery ApplicationRotationRecoveryObservation, desired host.PBMStorageConfiguration, history applicationAccessHistory, handover ApplicationRotationHandoverObservation, now time.Time) bool {
	v, review := e.value, request.request.Review
	raw, err := json.Marshal(v)
	if err != nil || e.digest != maintenanceDigest(raw) || v.Schema != "HostApplicationRotationRetirementEvidenceV1" || !request.fresh(now) || now.IsZero() || now.Location() != time.UTC {
		return false
	}
	for _, hash := range []string{v.RequestSHA256, v.RecoverySHA256, v.SecretStateSHA256, v.SecretObservationSHA256, v.SecretAccessSHA256, v.HandoverSHA256, v.PublicationSHA256} {
		if !hashPattern.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return false
		}
	}
	if review.Schema != "ApplicationRotationReviewV2" || !handover.Converged || handover.Second == nil || handover.Second.RequestSHA256 != request.SHA256() ||
		v.HandoverSHA256 != handover.SHA256() || v.PublicationSHA256 != handover.Second.PublicationSHA256 ||
		v.PreviousVersion != handover.Second.PreviousVersion || v.PublishedVersion != handover.Second.PublishedVersion ||
		v.PreviousVersion.Version == v.PublishedVersion.Version || recovery.ObservedAt.Before(handover.ObservedAt) || v.SecretObservedAt.Before(v.PublishedVersion.AddedAt) {
		return false
	}
	if recovery.Schema != "HostApplicationRotationRecoveryV1" || recovery.RequestSHA256 != request.SHA256() || recovery.OperationID != review.OperationID || recovery.AuthorizationSHA256 != review.Observation.AuthorizationSHA256 ||
		v.RequestSHA256 != request.SHA256() || v.RecoverySHA256 != recovery.SHA256() || history.digest != review.Observation.OriginalReceiptSHA256 || history.desired.SHA256() != review.Observation.ConfigurationSHA256 {
		return false
	}
	for _, at := range []time.Time{v.IssuedAt, v.ValidUntil, v.SecretObservedAt, v.SecretValidUntil, recovery.ObservedAt, recovery.ValidUntil} {
		if at.IsZero() || at.Location() != time.UTC {
			return false
		}
	}
	if now.Before(v.IssuedAt) || !now.Before(v.ValidUntil) || v.IssuedAt.Before(recovery.ObservedAt) || v.IssuedAt.Before(v.SecretObservedAt) ||
		v.SecretObservedAt.Before(request.request.IssuedAt) || !v.SecretObservedAt.Before(v.SecretValidUntil) || v.SecretValidUntil.After(v.SecretObservedAt.Add(time.Minute)) ||
		v.ValidUntil.After(v.IssuedAt.Add(30*time.Second)) || v.ValidUntil.After(request.request.ValidUntil) || v.ValidUntil.After(recovery.ValidUntil) || v.ValidUntil.After(v.SecretValidUntil) || v.ValidUntil.After(v.WindowEndBytes.ValidUntil) {
		return false
	}
	if v.WindowEndBytes.ObservedAt.Before(recovery.ObservedAt) || v.IssuedAt.Before(v.WindowEndBytes.VerifiedAt) || !v.WindowEndBytes.Matches(recovery.WindowEnd, recovery.RecoveryInput.Completed, now) ||
		desired.SHA256() == "" || desired.SHA256() != recovery.Storage.ConfigurationSHA256 || desired.SHA256() != recovery.RecoveryInput.Completed.ConfigurationSHA256 {
		return false
	}
	var storage struct {
		Storage struct {
			GCS struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(desired.JSON(), &storage) != nil || v.WindowEndBytes.Bucket != storage.Storage.GCS.Bucket || v.WindowEndBytes.Object != storage.Storage.GCS.Prefix+"/"+recovery.WindowEnd.Chunk.File {
		return false
	}
	for _, profile := range history.receipt.Profiles {
		if profile.Profile == review.Profile {
			return profile.User == review.ActiveUser && v.PreviousVersion == profile.Secret
		}
	}
	return false
}

// AcceptRetirementEvidence retains signed fresh reads under native handover and
// recovery custody. It grants no database mutation authority and writes no intent.
func (s *ApplicationRotationCustody) AcceptRetirementEvidence(ctx context.Context, raw []byte) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.clearRecoveryEvidence(); return ErrApplicationRotationRequest }
	if s.recovery == nil || s.handover == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	if err != nil {
		return fail()
	}
	evidence, err := verifyApplicationRotationRetirementEvidenceEnvelope(s.root, s.pin, raw)
	if err != nil || !evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, walltime.Now()) {
		return fail()
	}
	if s.revalidate(ctx, s.request) != nil || !evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, walltime.Now()) {
		return fail()
	}
	s.evidence = nil
	s.retirementEvidence = &evidence
	s.clearGraceAdmission()
	return nil
}

// Only signature verification retains these bytes. A public draft or journal
// cannot supply an authenticated envelope to a later durable intent writer.
func (e *applicationRotationRetirementEvidence) signedEnvelope(root *os.Root, pin string) ([]byte, error) {
	if e == nil || len(e.signed) == 0 {
		return nil, ErrApplicationRotationRequest
	}
	verified, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, e.signed)
	if err != nil || verified.digest != e.digest || verified.value != e.value {
		return nil, ErrApplicationRotationRequest
	}
	return bytes.Clone(e.signed), nil
}
