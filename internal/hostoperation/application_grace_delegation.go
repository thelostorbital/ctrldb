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
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const applicationGraceDelegationDomain = "CtrlDB Host Application Grace Delegation V1\n"
const MaxApplicationGraceDelegationBytes = 16 << 10

// ApplicationGraceDelegation is separately signed future scope, not an extension
// of interactive consent. It permits only the lock whose native scheduling intent
// starts within the short admission window and derives LockAfter = start + 24h.
// Later execution must match that exact intent and live metadata/UUIDs. A changed
// slot or cleared metadata terminates this scope; it grants no unlock or retry.
type ApplicationGraceDelegation struct {
	Schema                   string    `json:"schema"`
	RequestSHA256            string    `json:"requestSHA256"`
	ApprovalSHA256           string    `json:"approvalSHA256"`
	AuthorizationSHA256      string    `json:"authorizationSHA256"`
	HandoverSHA256           string    `json:"handoverSHA256"`
	RetirementEvidenceSHA256 string    `json:"retirementEvidenceSHA256"`
	RotationOperationID      string    `json:"rotationOperationId"`
	ProvisioningOperationID  string    `json:"provisioningOperationId"`
	Profile                  string    `json:"profile"`
	OldUser                  string    `json:"oldUser"`
	OldUserID                string    `json:"oldUserId"`
	NewUser                  string    `json:"newUser"`
	NewUserID                string    `json:"newUserId"`
	GraceHours               int       `json:"graceHours"`
	RecentUseSeconds         int       `json:"recentUseSeconds"`
	AfterInteractiveExpiry   bool      `json:"afterInteractiveExpiry"`
	EndCondition             string    `json:"endCondition"`
	IssuedAt                 time.Time `json:"issuedAt"`
	ScheduleBefore           time.Time `json:"scheduleBefore"`
}

type ApplicationGraceDelegationEnvelope struct {
	Schema     string          `json:"schema"`
	Delegation json.RawMessage `json:"delegation"`
	Signature  []byte          `json:"signature"`
}

type applicationGraceDelegation struct {
	value  ApplicationGraceDelegation
	digest string
	signed []byte
}

func ApplicationGraceDelegationSigningBytes(raw []byte) []byte {
	return append([]byte(applicationGraceDelegationDomain), raw...)
}

// DraftApplicationGraceDelegation only checks consistency; it supplies no
// signature or authority. The controller must derive its inputs from retained
// custody and fresh collected evidence. The host independently repeats those
// checks before retaining a signed grant, and the later executor needs the
// original durable scheduling intent, current native custody and recent history.
func DraftApplicationGraceDelegation(request ParsedApplicationRotationRequest, report ApplicationRotationHandoverObservation, evidence ApplicationRotationRetirementEvidence, now time.Time) (ApplicationGraceDelegation, error) {
	fail := func() (ApplicationGraceDelegation, error) {
		return ApplicationGraceDelegation{}, ErrApplicationRotationRequest
	}
	r := request.request.Review
	_, valid := rotationReviewLifetime(r)
	if now.IsZero() || now.Location() != time.UTC || !request.fresh(now) || r.Schema != "ApplicationRotationReviewV2" || !valid || r.Lifecycle == nil || r.Lifecycle.RetirementMode != "after-grace" || r.Lifecycle.GraceHours != 24 || !report.Converged || report.Second == nil || report.Second.RequestSHA256 != request.SHA256() {
		return fail()
	}
	raw, err := json.Marshal(evidence)
	if err != nil || evidence.Schema != "HostApplicationRotationRetirementEvidenceV1" || evidence.RequestSHA256 != request.SHA256() || evidence.HandoverSHA256 != report.SHA256() || evidence.PublicationSHA256 != report.Second.PublicationSHA256 || evidence.PreviousVersion != report.Second.PreviousVersion || evidence.PublishedVersion != report.Second.PublishedVersion || evidence.IssuedAt.Location() != time.UTC || evidence.ValidUntil.Location() != time.UTC || now.Before(evidence.IssuedAt) || !now.Before(evidence.ValidUntil) || evidence.ValidUntil.After(evidence.IssuedAt.Add(30*time.Second)) || evidence.ValidUntil.After(request.request.ValidUntil) {
		return fail()
	}
	if len(report.Second.Users.Pairs) != len(r.Observation.Pairs) {
		return fail()
	}
	v := ApplicationGraceDelegation{Schema: "HostApplicationGraceDelegationV1", RequestSHA256: request.SHA256(), ApprovalSHA256: request.request.ApprovalSHA256, AuthorizationSHA256: r.Observation.AuthorizationSHA256, HandoverSHA256: report.SHA256(), RetirementEvidenceSHA256: maintenanceDigest(raw), RotationOperationID: r.OperationID, ProvisioningOperationID: r.ApplyOperationID, Profile: r.Profile, OldUser: r.ActiveUser, NewUser: r.StandbyUser, GraceHours: 24, RecentUseSeconds: 300, AfterInteractiveExpiry: true, EndCondition: "slot-locked-or-retirement-metadata-changed", IssuedAt: now, ScheduleBefore: evidence.ValidUntil}
	found := false
	for i, pair := range report.Second.Users.Pairs {
		reviewed := r.Observation.Pairs[i]
		if pair.Profile != reviewed.Profile {
			return fail()
		}
		if pair.Profile != r.Profile {
			continue
		}
		if found || pair.A.User != reviewed.A.User || pair.B.User != reviewed.B.User || pair.A.UserID != reviewed.A.UserID || pair.B.UserID != reviewed.B.UserID || pair.A.UserID == pair.B.UserID || pair.A.State != "active" || pair.B.State != "active" || pair.A.OperationID != r.ApplyOperationID || pair.B.OperationID != r.ApplyOperationID {
			return fail()
		}
		old, next := pair.A, pair.B
		if old.User != r.ActiveUser {
			old, next = pair.B, pair.A
		}
		if old.User != r.ActiveUser || next.User != r.StandbyUser {
			return fail()
		}
		v.OldUserID, v.NewUserID = old.UserID, next.UserID
		found = true
	}
	if !found {
		return fail()
	}
	return v, nil
}

// Signature verification is separate from admission and never grants a reaper
// capability by itself. No public key is accepted from the incoming envelope.
func verifyApplicationGraceDelegation(root *os.Root, pin string, raw []byte) (applicationGraceDelegation, error) {
	fail := func() (applicationGraceDelegation, error) {
		return applicationGraceDelegation{}, ErrApplicationRotationRequest
	}
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxApplicationGraceDelegationBytes {
		return fail()
	}
	var envelope ApplicationGraceDelegationEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostApplicationGraceDelegationEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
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
	if hex.EncodeToString(sum[:]) != pin || !ed25519.Verify(ed25519.PublicKey(key), ApplicationGraceDelegationSigningBytes(envelope.Delegation), envelope.Signature) {
		return fail()
	}
	var value ApplicationGraceDelegation
	if json.Unmarshal(envelope.Delegation, &value) != nil || value.Schema != "HostApplicationGraceDelegationV1" {
		return fail()
	}
	canonical, err = json.Marshal(value)
	if err != nil || !bytes.Equal(envelope.Delegation, canonical) {
		return fail()
	}
	return applicationGraceDelegation{value, maintenanceDigest(canonical), bytes.Clone(raw)}, nil
}

// AcceptGraceDelegation authenticates future scope only during fresh interactive
// custody. It writes no intent, installs no worker and cannot enable scheduling.
func (s *ApplicationRotationCustody) AcceptGraceDelegation(ctx context.Context, raw []byte) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.clearRecoveryEvidence(); return ErrApplicationRotationRequest }
	if s.graceDelegation != nil || s.retirementEvidence == nil || s.recovery == nil || s.handover == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	grant, err := verifyApplicationGraceDelegation(s.root, s.pin, raw)
	if err != nil {
		return fail()
	}
	report, err := s.handover.report(s.root, s.request, walltime.Now())
	if err != nil {
		return fail()
	}
	expected, err := DraftApplicationGraceDelegation(s.request, report, s.retirementEvidence.value, grant.value.IssuedAt)
	if err != nil || expected != grant.value || walltime.Now().Before(grant.value.IssuedAt) || !s.retirementEvidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, walltime.Now()) || s.revalidate(ctx, s.request) != nil || !walltime.Now().Before(grant.value.ScheduleBefore) || ctx.Err() != nil {
		return fail()
	}
	if !graceScheduleAbsent(s.root) {
		return fail()
	}
	dirs, err := openGraceWorkerDirectories(s.root)
	if err != nil {
		return fail()
	}
	s.graceDirectories = dirs
	units, err := grantAutomation(s.native.proof.Configuration(), s.pin)
	if err != nil {
		return fail()
	}
	// The connection outlives this command; individual reads still use ctx.
	// Open bounds discovery independently and session cancellation closes it.
	client, err := hostsystemd.Open(s.ctx)
	if err != nil {
		return fail()
	}
	ready, err := client.InspectApplicationGrace(ctx, units)
	if err != nil {
		client.Close()
		return fail()
	}
	s.graceReadiness = ready
	if ready.Revalidate(ctx) != nil || dirs.check(s.root) != nil {
		return fail()
	}
	now := walltime.Now()
	if now.Before(grant.value.IssuedAt) || !now.Before(grant.value.ScheduleBefore) || !s.retirementEvidence.matches(s.request, *s.recovery, s.recoveryStorage, s.history, report, now) || ctx.Err() != nil {
		return fail()
	}
	s.graceDelegation = &grant
	if s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	return nil
}

// Caller holds session.mu. Renewal and refusal dispose of native readiness as
// well as the signed scope; neither can be revived from a historical receipt.
func (s *ApplicationRotationCustody) clearGraceAdmission() {
	s.graceDelegation = nil
	if s.graceReadiness != nil {
		s.graceReadiness.Close()
		s.graceReadiness = nil
	}
	if s.graceDirectories != nil {
		s.graceDirectories.close()
		s.graceDirectories = nil
	}
}
func (s *ApplicationRotationCustody) checkGraceReadiness(ctx context.Context) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	if s.graceDelegation == nil {
		if s.graceReadiness != nil || s.graceDirectories != nil {
			return ErrApplicationRotationRequest
		}
		return nil
	}
	if s.graceReadiness == nil || s.graceDirectories == nil || s.graceReadiness.Revalidate(ctx) != nil || s.graceDirectories.check(s.root) != nil {
		return ErrApplicationRotationRequest
	}
	return nil
}
