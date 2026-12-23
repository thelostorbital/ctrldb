// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const applicationRotationRestartDomain = "CtrlDB Host Application Rotation Restart V1\n"
const MaxApplicationRotationRestartBytes = 8 << 10

// ApplicationRotationRestartAcknowledgement is an operator's explicit assertion
// that consumers were restarted with the published version. It is not evidence
// of connection convergence, provider state, health, or permission to retire.
type ApplicationRotationRestartAcknowledgement struct {
	Schema            string             `json:"schema"`
	RequestSHA256     string             `json:"requestSHA256"`
	PublicationSHA256 string             `json:"publicationSHA256"`
	PublishedVersion  EscrowVersionWrite `json:"publishedVersion"`
	RestartedAt       time.Time          `json:"restartedAt"`
	IssuedAt          time.Time          `json:"issuedAt"`
	ValidUntil        time.Time          `json:"validUntil"`
}

type ApplicationRotationRestartEnvelope struct {
	Schema          string          `json:"schema"`
	Acknowledgement json.RawMessage `json:"acknowledgement"`
	Signature       []byte          `json:"signature"`
}

type applicationRotationRestart struct {
	value  ApplicationRotationRestartAcknowledgement
	digest string
}

func ApplicationRotationRestartSigningBytes(raw []byte) []byte {
	return append([]byte(applicationRotationRestartDomain), raw...)
}

func verifyApplicationRotationRestart(root *os.Root, pin string, raw []byte) (applicationRotationRestart, error) {
	fail := func() (applicationRotationRestart, error) {
		return applicationRotationRestart{}, ErrApplicationRotationRequest
	}
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxApplicationRotationRestartBytes {
		return fail()
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize || maintenanceDigest(key) != pin {
		return fail()
	}
	value, err := VerifyApplicationRotationRestartAcknowledgement(ed25519.PublicKey(key), raw)
	if err != nil {
		return fail()
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return fail()
	}
	return applicationRotationRestart{value, maintenanceDigest(canonical)}, nil
}

// VerifyApplicationRotationRestartAcknowledgement authenticates canonical bytes
// only. The caller must independently pin the key and validate request,
// publication and admission time; this function supplies no native authority.
func VerifyApplicationRotationRestartAcknowledgement(key ed25519.PublicKey, raw []byte) (ApplicationRotationRestartAcknowledgement, error) {
	fail := func() (ApplicationRotationRestartAcknowledgement, error) {
		return ApplicationRotationRestartAcknowledgement{}, ErrApplicationRotationRequest
	}
	if len(key) != ed25519.PublicKeySize || len(raw) == 0 || len(raw) > MaxApplicationRotationRestartBytes {
		return fail()
	}
	var envelope ApplicationRotationRestartEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostApplicationRotationRestartEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
		return fail()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	if !ed25519.Verify(key, ApplicationRotationRestartSigningBytes(envelope.Acknowledgement), envelope.Signature) {
		return fail()
	}
	var value ApplicationRotationRestartAcknowledgement
	if json.Unmarshal(envelope.Acknowledgement, &value) != nil || value.Schema != "HostApplicationRotationRestartAcknowledgementV1" {
		return fail()
	}
	canonical, err = json.Marshal(value)
	if err != nil || !bytes.Equal(envelope.Acknowledgement, canonical) {
		return fail()
	}
	return value, nil
}

// MatchesPublication checks admission consistency against an independently
// authenticated publication identity, without authenticating this value itself.
func (v ApplicationRotationRestartAcknowledgement) MatchesPublication(request ParsedApplicationRotationRequest, publicationSHA string, version EscrowVersionWrite, now time.Time) bool {
	raw, err := json.Marshal(v)
	return err == nil && v.PublicationSHA256 == publicationSHA && v.PublishedVersion == version && handoverAcknowledgementBound(applicationRotationRestart{v, maintenanceDigest(raw)}, request, now)
}

// Admission uses fresh consent and an independently loaded publication chain.
// The acknowledgement may subsequently be held as historical testimony only;
// its admission window must never become a renewed read or mutation lease.
func (a applicationRotationRestart) matches(request ParsedApplicationRotationRequest, history *rotationPublishedHistory, now time.Time) bool {
	v := a.value
	raw, err := json.Marshal(v)
	if err != nil || a.digest != maintenanceDigest(raw) || history == nil || history.files[5] == nil || !request.fresh(now) || now.IsZero() || now.Location() != time.UTC || request.request.Review.Schema != "ApplicationRotationReviewV2" || request.request.Review.Lifecycle == nil || request.request.Review.Lifecycle.RestartMode != "manual" {
		return false
	}
	if v.Schema != "HostApplicationRotationRestartAcknowledgementV1" || v.RequestSHA256 != request.SHA256() || v.PublicationSHA256 != maintenanceDigest(history.files[5].data) || v.PublishedVersion != history.result.Version {
		return false
	}
	for _, at := range []time.Time{v.RestartedAt, v.IssuedAt, v.ValidUntil} {
		if at.IsZero() || at.Location() != time.UTC {
			return false
		}
	}
	return !v.RestartedAt.Before(history.result.RecordedAt) && !v.IssuedAt.Before(v.RestartedAt) && !v.IssuedAt.Before(request.request.IssuedAt) && !now.Before(v.IssuedAt) && now.Before(v.ValidUntil) && !v.ValidUntil.After(v.IssuedAt.Add(30*time.Second)) && !v.ValidUntil.After(request.request.ValidUntil) && v.IssuedAt.Sub(v.RestartedAt) <= time.Duration(request.request.Review.Lifecycle.WaitForRestartSeconds)*time.Second
}

// AcceptRestartAcknowledgement retains authenticated testimony under the same
// native custody and publication history. It performs reads only. Refresh,
// another evidence phase, failure and closure discard the retained testimony.
func (s *ApplicationRotationCustody) AcceptRestartAcknowledgement(ctx context.Context, raw []byte) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.clearRecoveryEvidence(); return ErrApplicationRotationRequest }
	if s.restart != nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	history, err := loadRotationPublishedHistory(s.root, s.pin, s.request, walltime.Now())
	if err != nil || history.preparation.AuthorizationSHA256 != s.native.proof.SHA256() || !history.matchesOriginal(s.history) {
		return fail()
	}
	ack, err := verifyApplicationRotationRestart(s.root, s.pin, raw)
	if err != nil || !ack.matches(s.request, history, walltime.Now()) || s.revalidate(ctx, s.request) != nil || history.check(s.root) != nil || !ack.matches(s.request, history, walltime.Now()) {
		return fail()
	}
	s.clearRecoveryEvidence()
	s.restart = &ack
	return nil
}
