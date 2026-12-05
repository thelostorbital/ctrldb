// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var errApplicationRotationHealth = errors.New("application rotation health observation refused")

// ApplicationRotationHealthObservation records HTTPS status observations only.
// It does not prove consumer credential selection, connection convergence, PITR
// continuity or permission to complete/release a rotation. No public constructor
// or deserializer can turn saved JSON into this observation.
type ApplicationRotationHealthObservation struct {
	data []byte
}

func (o ApplicationRotationHealthObservation) JSON() []byte { return bytes.Clone(o.data) }
func (o ApplicationRotationHealthObservation) SHA256() string {
	if len(o.data) == 0 {
		return ""
	}
	return backupHash(o.data)
}

type applicationRotationHealthSample struct {
	Name, TargetSHA256     string
	Status                 int
	StartedAt, CompletedAt time.Time
}

type applicationRotationHealthRecord struct {
	Schema, RequestSHA256, SecretDisableSHA256, Profile string
	DisabledAt, StartedAt, CompletedAt, ValidUntil      time.Time
	Checks                                              []applicationRotationHealthSample
	Ownership                                           json.RawMessage
}

func applicationRotationHealthHTTP(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ObserveApplicationHealth checks the reviewed non-secret HTTPS endpoints after
// this session successfully disabled the previous secret. Current lifecycle
// consent and continuous ownership remain required throughout. The dedicated
// HTTP client carries no cloud credentials, cookies or environment proxy, follows
// no redirects, verifies TLS and records no response headers/body or raw errors.
func (h *ApplicationRotationHost) ObserveApplicationHealth(ctx context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval) (ApplicationRotationHealthObservation, error) {
	client := applicationRotationHealthHTTP(5 * time.Minute)
	defer client.CloseIdleConnections()
	return h.observeApplicationHealth(ctx, owner, approval, client)
}

func (h *ApplicationRotationHost) observeApplicationHealth(parent context.Context, owner *control.DeploymentOwnership, approval control.DeploymentApproval, client *http.Client) (ApplicationRotationHealthObservation, error) {
	if h == nil || h.state == nil {
		return ApplicationRotationHealthObservation{}, errApplicationRotationHealth
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationHealthObservation, error) {
		_ = s.refuse()
		return ApplicationRotationHealthObservation{}, errApplicationRotationHealth
	}
	if parent == nil || parent.Err() != nil || client == nil || owner == nil || !s.current() || s.wire == nil || s.secretDisabling == nil {
		return fail()
	}
	j := applicationRotationHealthCompleted(s, owner, approval, s.last)
	if j == nil {
		return fail()
	}
	policy := s.request.Review.Lifecycle
	if policy == nil || !policy.ValidFor(s.request.Review.ValidUntil.Sub(s.request.Review.CreatedAt)) {
		return fail()
	}
	started := s.clock().UTC()
	until := started.Add(time.Duration(policy.HealthTimeoutSeconds) * time.Second)
	for _, bound := range []time.Time{s.evidenceUntil(), s.request.ValidUntil, approval.ValidUntil()} {
		if bound.Before(until) {
			until = bound
		}
	}
	ctx, cancel := context.WithDeadline(s.ctx, until)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	current := func() bool {
		if parent.Err() != nil || ctx.Err() != nil || !s.current() || s.last.Before(j.completedAt) || !s.last.Before(until) || applicationRotationHealthCompleted(s, owner, approval, s.last) != j {
			return false
		}
		_, err := s.wire.Challenge()
		now := s.clock().UTC()
		if err != nil || parent.Err() != nil || ctx.Err() != nil || now.Before(s.last) || !now.Before(until) {
			return false
		}
		s.last = now
		return true
	}
	if !current() {
		return fail()
	}
	record := applicationRotationHealthRecord{Schema: "ApplicationRotationHealthV1", RequestSHA256: j.requestSHA, SecretDisableSHA256: j.completionSHA, Profile: s.request.Review.Profile, DisabledAt: j.completedAt, StartedAt: started, ValidUntil: until}
	ownership, err := control.DuringApplicationRotationStage(ctx, owner, approval, until, func(stageCtx context.Context) error {
		guard := func() bool { return stageCtx.Err() == nil && current() }
		held, err := owner.Observe(stageCtx)
		if err != nil || !guard() || !rotationSchedulingOwnerMatches(held, s.request, s.last) {
			return errApplicationRotationHealth
		}
		checks, err := collectApplicationRotationHealth(stageCtx, *policy, client, s.clock, guard)
		if err != nil || !guard() {
			return errApplicationRotationHealth
		}
		record.Checks, record.CompletedAt = checks, s.last
		return nil
	})
	if err != nil || !current() || !rotationSchedulingOwnerMatches(ownership, s.request, s.last) || record.CompletedAt.Before(started) || len(record.Checks) != len(policy.HealthChecks) {
		return fail()
	}
	record.Ownership = ownership.JSON()
	if ownership.ValidUntil().Before(record.ValidUntil) {
		record.ValidUntil = ownership.ValidUntil()
	}
	raw, err := json.Marshal(record)
	if err != nil || !current() || !rotationSchedulingOwnerMatches(ownership, s.request, s.last) {
		return fail()
	}
	return ApplicationRotationHealthObservation{data: raw}, nil
}

// Historical completion never renews the old mutation deadline. It must remain
// attached to the same private journal, request, current approval and owner.
func applicationRotationHealthCompleted(s *applicationRotationHostState, owner *control.DeploymentOwnership, approval control.DeploymentApproval, now time.Time) *applicationRotationSecretDisableJournal {
	if s == nil || s.closed || owner == nil || s.secretDisabling == nil || !applicationRotationLifecycleApprovalMatches(s.request, approval, now) {
		return nil
	}
	j := s.secretDisabling
	if j.session != s || j.owner != owner || !iamValidUTC(j.completedAt) || now.Before(j.completedAt) || j.completionSHA == "" || len(j.records) != len(applicationRotationSecretDisableSlots) || !j.check() || backupHash(j.records["verified"].data) != j.completionSHA || !bytes.Equal(j.approval.JSON(), approval.JSON()) || !j.matches(s, j.completedAt) {
		return nil
	}
	return j
}

// The private collector is reached only after the owned completion guard above.
// Tests may supply a trusted local transport; production always builds the
// dedicated credential-free client in ObserveApplicationHealth.
func collectApplicationRotationHealth(ctx context.Context, policy hostoperation.ApplicationRotationLifecycle, client *http.Client, clock func() time.Time, current func() bool) ([]applicationRotationHealthSample, error) {
	fail := func() ([]applicationRotationHealthSample, error) { return nil, errApplicationRotationHealth }
	if ctx == nil || ctx.Err() != nil || client == nil || clock == nil || current == nil || !policy.ValidFor(4*time.Hour) || !current() {
		return fail()
	}
	until := clock().UTC().Add(time.Duration(policy.HealthTimeoutSeconds) * time.Second)
	bounded, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	last := clock().UTC()
	guard := func() bool {
		now := clock().UTC()
		ok := bounded.Err() == nil && !now.Before(last) && now.Before(until) && current()
		last = now
		return ok
	}
	var samples []applicationRotationHealthSample
	for _, target := range policy.HealthChecks {
		if !guard() {
			return fail()
		}
		started := last
		request, err := http.NewRequestWithContext(bounded, http.MethodGet, target.URL, nil)
		if err != nil {
			return fail()
		}
		request.Close = true
		response, err := client.Do(request)
		if err != nil {
			return fail()
		}
		status := response.StatusCode
		closeErr := response.Body.Close()
		if closeErr != nil || !guard() || status != target.Expect {
			return fail()
		}
		samples = append(samples, applicationRotationHealthSample{Name: target.Name, TargetSHA256: backupHash([]byte(target.URL)), Status: status, StartedAt: started, CompletedAt: last})
	}
	if !guard() {
		return fail()
	}
	return samples, nil
}
