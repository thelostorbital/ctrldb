// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ApplicationPublishedSecret retains historical version identities accepted
// through the authenticated original-host exchange. It is not current user,
// provider, ownership or permission evidence. There is deliberately no public
// constructor or deserializer: after a restart, inspect publication again.
// A retained value may outlive its read session solely as an identity claim.
type ApplicationPublishedSecret struct {
	data   []byte
	digest string
}

type applicationPublishedSecretRecord struct {
	Schema            string                           `json:"schema"`
	HistorySHA256     string                           `json:"historySHA256"`
	Profile           string                           `json:"profile"`
	RequestSHA256     string                           `json:"requestSHA256"`
	PublicationSHA256 string                           `json:"publicationSHA256"`
	PreviousVersion   hostoperation.EscrowVersionWrite `json:"previousVersion"`
	PublishedVersion  hostoperation.EscrowVersionWrite `json:"publishedVersion"`
	AcceptedAt        time.Time                        `json:"acceptedAt"`
	HistoricalOnly    bool                             `json:"historicalOnly"`
}

func (p ApplicationPublishedSecret) JSON() []byte   { return bytes.Clone(p.data) }
func (p ApplicationPublishedSecret) SHA256() string { return p.digest }

func (s *applicationRotationHostState) capturePublishedSecret(report hostoperation.ApplicationRotationPublicationObservation, started, completed, accepted time.Time) (ApplicationPublishedSecret, error) {
	if s == nil || !s.publicationMatches(report, started, completed, accepted) || !s.history.source.unchanged() {
		return ApplicationPublishedSecret{}, errApplicationHistory
	}
	record := applicationPublishedSecretRecord{Schema: "ApplicationPublishedSecretV1", HistorySHA256: s.history.SHA256(), Profile: s.request.Review.Profile, RequestSHA256: report.RequestSHA256, PublicationSHA256: report.PublicationSHA256, PreviousVersion: report.PreviousVersion, PublishedVersion: report.PublishedVersion, AcceptedAt: accepted, HistoricalOnly: true}
	data, err := json.Marshal(record)
	if err != nil {
		return ApplicationPublishedSecret{}, errApplicationHistory
	}
	claim := ApplicationPublishedSecret{data: data, digest: backupHash(data)}
	if _, err := claim.secretRequest(s.history, accepted); err != nil {
		return ApplicationPublishedSecret{}, errApplicationHistory
	}
	return claim, nil
}

// PublishedSecret must be called after a successful publication inspection and
// before this exchange closes or moves to another phase. Returned bytes do not
// alias session state. The result carries no live session or mutation capability.
func (h *ApplicationRotationHost) PublishedSecret() (ApplicationPublishedSecret, error) {
	if h == nil || h.state == nil {
		return ApplicationPublishedSecret{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() || s.wire == nil || s.published == nil {
		return ApplicationPublishedSecret{}, s.refuse()
	}
	if _, err := s.wire.Challenge(); err != nil || !s.current() {
		return ApplicationPublishedSecret{}, s.refuse()
	}
	if _, err := s.published.secretRequest(s.history, s.last); err != nil || !s.current() {
		return ApplicationPublishedSecret{}, s.refuse()
	}
	return ApplicationPublishedSecret{data: bytes.Clone(s.published.data), digest: s.published.digest}, nil
}

func (p ApplicationPublishedSecret) secretRequest(h *ApplicationHistory, now time.Time) (ApplicationSecretStateRequest, error) {
	fail := func() (ApplicationSecretStateRequest, error) {
		return ApplicationSecretStateRequest{}, errApplicationHistory
	}
	if !iamValidUTC(now) || h == nil || len(p.data) == 0 || len(p.data) > 16<<10 || backupHash(p.data) != p.digest || h.SHA256() == "" {
		return fail()
	}
	var record applicationPublishedSecretRecord
	if !canonicalGrowthRecord(p.data, &record) || record.Schema != "ApplicationPublishedSecretV1" || !record.HistoricalOnly || record.HistorySHA256 != h.SHA256() || !iamValidUTC(record.AcceptedAt) || now.Before(record.AcceptedAt) {
		return fail()
	}
	for _, digest := range []string{record.HistorySHA256, record.RequestSHA256, record.PublicationSHA256, record.PublishedVersion.SHA256} {
		if !iamSHA256Pattern.MatchString(digest) || digest == strings.Repeat("0", 64) {
			return fail()
		}
	}
	request, err := h.originalApplicationSecretRequest(record.Profile)
	if err != nil || len(request.EnabledVersions) != 1 {
		return fail()
	}
	matched := false
	for _, profile := range h.receipt.Profiles {
		if profile.Profile == record.Profile {
			matched = profile.Secret == record.PreviousVersion
		}
	}
	v := record.PublishedVersion
	_, canonical, valid := escrowVersionIdentity(v.Version, request.Original.Name, h.source.number)
	_, previous, priorValid := escrowVersionIdentity(record.PreviousVersion.Version, request.Original.Name, h.source.number)
	if !matched || !valid || !priorValid || canonical != v.Version || canonical == previous || v.Key != "app-"+record.Profile || !iamValidUTC(v.AddedAt) || v.AddedAt.Before(request.Original.CreatedAt) || v.AddedAt.Before(record.PreviousVersion.AddedAt) || v.AddedAt.After(record.AcceptedAt) || len(v.Etag) < 3 || len(v.Etag) > 256 || v.Etag[0] != '"' || v.Etag[len(v.Etag)-1] != '"' || strings.ContainsAny(v.Etag, "\r\n\t") {
		return fail()
	}
	request.EnabledVersions = append(request.EnabledVersions, EscrowVersionClaim{Key: request.Original.Key, Version: v.Version, HostReportedSHA256: v.SHA256})
	request.LatestVersion = v.Version
	return request, nil
}

// ObservePublishedApplicationSecretAccess uses historical accepted publication
// identities as pins for entirely fresh two-version metadata and IAM reads. A
// closed/expired read session does not invalidate historical identities, but it
// supplies no authority for this observation or any later mutation. Fresh native
// user, ownership, recovery and handover evidence remain separate requirements.
func (c *ReadClient) ObservePublishedApplicationSecretAccess(ctx context.Context, h *ApplicationHistory, published ApplicationPublishedSecret) (ApplicationSecretAccessObservation, error) {
	fail := func() (ApplicationSecretAccessObservation, error) {
		return ApplicationSecretAccessObservation{}, errApplicationHistory
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	request, err := published.secretRequest(h, started)
	if err != nil {
		return fail()
	}
	observed, err := c.ObserveApplicationSecretAccess(ctx, h.source.inputs.Account, request)
	completed := c.clock().UTC()
	if err != nil || ctx.Err() != nil || completed.Before(started) || observed.observedAt.Before(started) || !observed.FreshAt(completed) {
		return fail()
	}
	if _, err := published.secretRequest(h, completed); err != nil {
		return fail()
	}
	return observed, nil
}
