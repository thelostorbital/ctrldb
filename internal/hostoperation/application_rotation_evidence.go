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

const applicationRotationEvidenceDomain = "CtrlDB Host Application Rotation Evidence V1\n"
const MaxApplicationRotationEvidenceBytes = 32 << 10

// ApplicationRotationControllerEvidence is the controller's attestation of
// independent reads for the retained host challenge. It covers the original
// enabled version only; later rotations require authenticated rotation history.
// Signature and binding checks do not grant password-changing authority.
type ApplicationRotationControllerEvidence struct {
	Schema                  string                        `json:"schema"`
	RequestSHA256           string                        `json:"requestSHA256"`
	RecoverySHA256          string                        `json:"recoverySHA256"`
	SecretStateSHA256       string                        `json:"secretStateSHA256"`
	SecretObservationSHA256 string                        `json:"secretObservationSHA256"`
	SecretAccessSHA256      string                        `json:"secretAccessSHA256"`
	EnabledVersion          EscrowVersionWrite            `json:"enabledVersion"`
	SecretObservedAt        time.Time                     `json:"secretObservedAt"`
	SecretValidUntil        time.Time                     `json:"secretValidUntil"`
	WindowEndBytes          PITRWindowEndByteVerification `json:"windowEndBytes"`
	IssuedAt                time.Time                     `json:"issuedAt"`
	ValidUntil              time.Time                     `json:"validUntil"`
}

type ApplicationRotationEvidenceEnvelope struct {
	Schema    string          `json:"schema"`
	Evidence  json.RawMessage `json:"evidence"`
	Signature []byte          `json:"signature"`
}

type applicationRotationEvidence struct {
	value  ApplicationRotationControllerEvidence
	digest string
}

func (o ApplicationRotationRecoveryObservation) SHA256() string {
	raw, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return maintenanceDigest(raw)
}

func ApplicationRotationEvidenceSigningBytes(raw []byte) []byte {
	return append([]byte(applicationRotationEvidenceDomain), raw...)
}

// MatchesOriginal checks draft consistency against independently authenticated
// original access history. It does not authenticate the supplied recovery report
// or provider reads, verify a signature, or replace retained host custody.
func (v ApplicationRotationControllerEvidence) MatchesOriginal(request ParsedApplicationRotationRequest, recovery ApplicationRotationRecoveryObservation, storage host.PBMStorageConfiguration, access host.AccessConfiguration, receipt AccessReceipt, now time.Time) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	original, err := json.Marshal(receipt)
	if err != nil {
		return false
	}
	history := applicationAccessHistory{desired: access, receipt: receipt, digest: maintenanceDigest(original)}
	return (applicationRotationEvidence{v, maintenanceDigest(raw)}).matches(request, recovery, storage, history, now)
}

func verifyApplicationRotationEvidenceEnvelope(root *os.Root, pin string, raw []byte) (applicationRotationEvidence, error) {
	fail := func() (applicationRotationEvidence, error) {
		return applicationRotationEvidence{}, ErrApplicationRotationRequest
	}
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxApplicationRotationEvidenceBytes {
		return fail()
	}
	var envelope ApplicationRotationEvidenceEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostApplicationRotationEvidenceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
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
	if hex.EncodeToString(sum[:]) != pin || !ed25519.Verify(ed25519.PublicKey(key), ApplicationRotationEvidenceSigningBytes(envelope.Evidence), envelope.Signature) {
		return fail()
	}
	var evidence ApplicationRotationControllerEvidence
	if json.Unmarshal(envelope.Evidence, &evidence) != nil {
		return fail()
	}
	canonical, err = json.Marshal(evidence)
	if err != nil || !bytes.Equal(envelope.Evidence, canonical) || evidence.Schema != "HostApplicationRotationControllerEvidenceV1" {
		return fail()
	}
	return applicationRotationEvidence{evidence, maintenanceDigest(canonical)}, nil
}

// matches checks an authenticated statement against values retained by this
// exact host session, never values rehydrated from the incoming document.
func (e applicationRotationEvidence) matches(request ParsedApplicationRotationRequest, recovery ApplicationRotationRecoveryObservation, desired host.PBMStorageConfiguration, history applicationAccessHistory, now time.Time) bool {
	v, review := e.value, request.request.Review
	raw, err := json.Marshal(v)
	if err != nil || e.digest != maintenanceDigest(raw) || v.Schema != "HostApplicationRotationControllerEvidenceV1" || !request.fresh(now) || now.IsZero() || now.Location() != time.UTC {
		return false
	}
	for _, hash := range []string{v.RequestSHA256, v.RecoverySHA256, v.SecretStateSHA256, v.SecretObservationSHA256, v.SecretAccessSHA256} {
		if !hashPattern.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return false
		}
	}
	if recovery.Schema != "HostApplicationRotationRecoveryV1" || recovery.RequestSHA256 != request.SHA256() || recovery.OperationID != review.OperationID || recovery.AuthorizationSHA256 != review.Observation.AuthorizationSHA256 ||
		v.RequestSHA256 != request.SHA256() || v.RecoverySHA256 != recovery.SHA256() || v.SecretStateSHA256 != review.SecretMetadataSHA256 || history.digest != review.Observation.OriginalReceiptSHA256 || history.desired.SHA256() != review.Observation.ConfigurationSHA256 {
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
			return profile.User == review.ActiveUser && v.EnabledVersion == profile.Secret
		}
	}
	return false
}

// AcceptControllerEvidence authenticates and retains read evidence only. It
// neither writes a journal nor acquires a database mutation capability. Native
// descriptors, original history and live cloud ownership bracket acceptance.
func (s *ApplicationRotationCustody) AcceptControllerEvidence(ctx context.Context, raw []byte) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.clearRecoveryEvidence(); return ErrApplicationRotationRequest }
	// A publication attempt consumes this one-version evidence phase, even if
	// the provider acknowledgement was lost. Fresh history and two-version
	// observation are required before a later session can continue.
	if s.preparation != nil && s.preparation.publicationAttempted || s.recovery == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	evidence, err := verifyApplicationRotationEvidenceEnvelope(s.root, s.pin, raw)
	if err != nil || !evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, walltime.Now()) {
		return fail()
	}
	if s.revalidate(ctx, s.request) != nil || !evidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, walltime.Now()) {
		return fail()
	}
	s.retirementEvidence = nil
	s.evidence = &evidence
	return nil
}
