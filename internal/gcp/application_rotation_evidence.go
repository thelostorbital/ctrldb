// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// DraftOriginalApplicationRotationEvidence composes read evidence for the first
// rotation only. The caller must obtain recovery from its authenticated retained
// host exchange and bytes from VerifyBackupPITRWindowEndBytes. This function does
// not sign, perform provider reads, authenticate public byte-proof values, or
// grant mutation authority. The host independently matches the signed result to
// its retained recovery observation; refreshing the request invalidates it.
func DraftOriginalApplicationRotationEvidence(h *ApplicationHistory, public ed25519.PublicKey, signed []byte, recovery hostoperation.ApplicationRotationRecoveryObservation, secret ApplicationSecretAccessObservation, proof hostoperation.PITRWindowEndByteVerification, now time.Time) (hostoperation.ApplicationRotationControllerEvidence, error) {
	fail := func() (hostoperation.ApplicationRotationControllerEvidence, error) {
		return hostoperation.ApplicationRotationControllerEvidence{}, errApplicationHistory
	}
	if !iamValidUTC(now) {
		return fail()
	}
	request, err := applicationRotationHistoryRequest(h, public, signed, now)
	if err != nil || !secret.MatchesRotationReview(request.Review, now) {
		return fail()
	}
	original, err := h.originalApplicationSecretRequest(request.Review.Profile)
	if err != nil || len(original.EnabledVersions) != 1 {
		return fail()
	}
	// MatchesRotationReview binds stable metadata, but a public state request
	// could have pinned a different enabled version. Require original custody,
	// including creation identity and the exact version's host-reported hash.
	var metadata struct {
		State applicationSecretState `json:"state"`
	}
	if json.Unmarshal(secret.metadata.data, &metadata) != nil || metadata.State.Sink.Identity != original.Original || len(metadata.State.Enabled) != 1 {
		return fail()
	}
	claim := original.EnabledVersions[0]
	_, version, ok := escrowVersionIdentity(claim.Version, original.Original.Name, h.source.number)
	if !ok || metadata.State.LatestVersion != version || metadata.State.Enabled[0].Version != version || metadata.State.Enabled[0].Key != claim.Key || metadata.State.Enabled[0].HostReportedSHA256 != claim.HostReportedSHA256 {
		return fail()
	}
	access, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return fail()
	}
	storage, err := host.RenderProvisionedPBMStorage(h.configuration)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return fail()
	}
	parsed, err := hostoperation.ParseApplicationRotationRequest(raw, now)
	if err != nil {
		return fail()
	}
	until := now.Add(30 * time.Second)
	for _, bound := range []time.Time{request.ValidUntil, recovery.ValidUntil, secret.validUntil, secret.metadata.validUntil, proof.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	secretUntil := secret.validUntil
	if secret.metadata.validUntil.Before(secretUntil) {
		secretUntil = secret.metadata.validUntil
	}
	var enabled hostoperation.EscrowVersionWrite
	for _, profile := range h.receipt.Profiles {
		if profile.Profile == request.Review.Profile {
			enabled = profile.Secret
		}
	}
	value := hostoperation.ApplicationRotationControllerEvidence{
		Schema: "HostApplicationRotationControllerEvidenceV1", RequestSHA256: parsed.SHA256(), RecoverySHA256: recovery.SHA256(),
		SecretStateSHA256: secret.metadata.StateSHA256(), SecretObservationSHA256: secret.metadata.SHA256(), SecretAccessSHA256: secret.SHA256(),
		EnabledVersion:   enabled,
		SecretObservedAt: secret.observedAt, SecretValidUntil: secretUntil, WindowEndBytes: proof, IssuedAt: now, ValidUntil: until,
	}
	if !value.MatchesOriginal(parsed, recovery, storage, access, h.receipt, now) || !h.source.unchanged() {
		return fail()
	}
	return value, nil
}
