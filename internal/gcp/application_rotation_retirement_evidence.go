// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Compare fresh, privately collected provider observations with independently
// retained publication identities. Two enabled versions deliberately have a
// different state digest from the original one-version rotation review.
func (o ApplicationSecretAccessObservation) matchesPublished(h *ApplicationHistory, published ApplicationPublishedSecret, now time.Time) bool {
	if !iamValidUTC(now) || !o.FreshAt(now) {
		return false
	}
	request, err := published.secretRequest(h, now)
	if err != nil || len(request.EnabledVersions) != 2 {
		return false
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return false
	}
	var record applicationPublishedSecretRecord
	if !canonicalGrowthRecord(published.data, &record) {
		return false
	}
	var metadata struct {
		Schema              string                 `json:"schema"`
		Account             string                 `json:"account"`
		ProjectNumber       string                 `json:"projectNumber"`
		ConfigurationSHA256 string                 `json:"configurationSHA256"`
		Profile             string                 `json:"profile"`
		StateSHA256         string                 `json:"stateSHA256"`
		State               applicationSecretState `json:"state"`
	}
	if json.Unmarshal(o.metadata.data, &metadata) != nil || metadata.Schema != "ApplicationSecretStateV1" || metadata.Account != h.source.inputs.Account || metadata.ProjectNumber != h.source.number || metadata.ConfigurationSHA256 != desired.SHA256() || metadata.Profile != request.Profile || metadata.State.Sink.Identity != request.Original || len(metadata.State.Enabled) != 2 {
		return false
	}
	raw, err := json.Marshal(metadata.State)
	if err != nil || backupHash(raw) != o.metadata.StateSHA256() || metadata.StateSHA256 != o.metadata.StateSHA256() {
		return false
	}
	_, latest, ok := escrowVersionIdentity(request.LatestVersion, request.Original.Name, h.source.number)
	if !ok || metadata.State.LatestVersion != latest {
		return false
	}
	seen := map[string]bool{}
	for _, version := range metadata.State.Enabled {
		if seen[version.Version] {
			return false
		}
		seen[version.Version] = true
		matched := false
		for i, claim := range request.EnabledVersions {
			_, canonical, valid := escrowVersionIdentity(claim.Version, request.Original.Name, h.source.number)
			created := record.PreviousVersion.AddedAt
			if i == 1 {
				created = record.PublishedVersion.AddedAt
			}
			if valid && version.Version == canonical && version.Key == claim.Key && version.HostReportedSHA256 == claim.HostReportedSHA256 && version.CreatedAt.Equal(created) {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	return h.source.unchanged()
}

// The only source for this historical claim is the session's accepted report.
// Public JSON cannot create handover custody or choose the version identities.
func (s *applicationRotationHostState) retirementSecretMatches(secret ApplicationSecretAccessObservation, now time.Time) (hostoperation.ApplicationRotationHandoverObservation, error) {
	fail := func() (hostoperation.ApplicationRotationHandoverObservation, error) {
		return hostoperation.ApplicationRotationHandoverObservation{}, errApplicationHistory
	}
	report, err := s.retainedHandover(now)
	if err != nil || secret.observedAt.Before(s.request.IssuedAt) || secret.metadata.observedAt.Before(s.request.IssuedAt) {
		return fail()
	}
	second := report.Second
	record := applicationPublishedSecretRecord{Schema: "ApplicationPublishedSecretV1", HistorySHA256: s.history.SHA256(), Profile: s.request.Review.Profile, RequestSHA256: second.RequestSHA256, PublicationSHA256: second.PublicationSHA256, PreviousVersion: second.PreviousVersion, PublishedVersion: second.PublishedVersion, AcceptedAt: s.handover.accepted, HistoricalOnly: true}
	raw, err := json.Marshal(record)
	if err != nil || !secret.matchesPublished(s.history, ApplicationPublishedSecret{raw, backupHash(raw)}, now) {
		return fail()
	}
	return report, nil
}

func (s *applicationRotationHostState) draftRetirementEvidence(secret ApplicationSecretAccessObservation, proof hostoperation.PITRWindowEndByteVerification, now time.Time) (hostoperation.ApplicationRotationRetirementEvidence, error) {
	fail := func() (hostoperation.ApplicationRotationRetirementEvidence, error) {
		return hostoperation.ApplicationRotationRetirementEvidence{}, errApplicationHistory
	}
	if s == nil || s.recovery == nil {
		return fail()
	}
	report, err := s.retirementSecretMatches(secret, now)
	if err != nil {
		return fail()
	}
	request, err := applicationRotationHistoryRequest(s.history, s.public, s.signed, now)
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
	access, err := host.RenderProvisionedAccess(s.history.configuration)
	if err != nil {
		return fail()
	}
	storage, err := host.RenderProvisionedPBMStorage(s.history.configuration)
	if err != nil {
		return fail()
	}
	until := now.Add(30 * time.Second)
	secretUntil := secret.validUntil
	if secret.metadata.validUntil.Before(secretUntil) {
		secretUntil = secret.metadata.validUntil
	}
	for _, bound := range []time.Time{s.until, request.ValidUntil, s.recovery.ValidUntil, secretUntil, proof.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	value := hostoperation.ApplicationRotationRetirementEvidence{Schema: "HostApplicationRotationRetirementEvidenceV1", RequestSHA256: parsed.SHA256(), RecoverySHA256: s.recovery.SHA256(), SecretStateSHA256: secret.metadata.StateSHA256(), SecretObservationSHA256: secret.metadata.SHA256(), SecretAccessSHA256: secret.SHA256(), HandoverSHA256: report.SHA256(), PublicationSHA256: report.Second.PublicationSHA256, PreviousVersion: report.Second.PreviousVersion, PublishedVersion: report.Second.PublishedVersion, SecretObservedAt: secret.observedAt, SecretValidUntil: secretUntil, WindowEndBytes: proof, IssuedAt: now, ValidUntil: until}
	if !value.MatchesHandover(parsed, *s.recovery, storage, access, s.history.receipt, report, now) || !s.history.source.unchanged() {
		return fail()
	}
	return value, nil
}
