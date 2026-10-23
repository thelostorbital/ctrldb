// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// ApplicationRotationHost retains an authenticated, read-only host exchange.
// Copies share one terminal state. Provider pins and original local history
// remain binding; renewal cannot extend their lifetime or grant mutation rights.
type ApplicationRotationHost struct{ state *applicationRotationHostState }
type applicationRotationHostState struct {
	mu          sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	public      ed25519.PublicKey
	signed      []byte
	request     hostoperation.ApplicationRotationRequest
	recovery    *hostoperation.ApplicationRotationRecoveryObservation
	collected   *hostoperation.ApplicationRotationControllerEvidence
	history     *ApplicationHistory
	access      hosttransport.Request
	pin         BootstrapHostKeyObservation
	target      BootstrapHostKeyTarget
	profile     OSLoginIdentity
	wire        *hosttransport.ApplicationRotationSession
	clock       func() time.Time
	identity    func(context.Context) (string, error)
	until, last time.Time
	closed      bool
}

func applicationRotationHistoryRequest(h *ApplicationHistory, public ed25519.PublicKey, signed []byte, now time.Time) (hostoperation.ApplicationRotationRequest, error) {
	fail := func() (hostoperation.ApplicationRotationRequest, error) {
		return hostoperation.ApplicationRotationRequest{}, errApplicationHistory
	}
	if h == nil || h.source == nil || h.grant == nil || !h.source.unchanged() || backupHash(h.data) != h.digest || len(public) != ed25519.PublicKeySize || backupHash(public) != h.grant.SessionKeySHA256() || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationEnvelopeBytes {
		return fail()
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(signed, &envelope) || envelope.Schema != "HostApplicationRotationEnvelopeV1" || !ed25519.Verify(public, hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	if _, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now); err != nil {
		return fail()
	}
	var request hostoperation.ApplicationRotationRequest
	if !canonicalGrowthRecord(envelope.Request, &request) {
		return fail()
	}
	s := h.source
	v := request.Review
	op := s.approval.Scope().OperationID
	completion := s.files["deployment-storage-admission-"+op+".deployment-terminal-result.json"]
	enrollment := s.files["deployment-host-enrollment-"+op+".receipt.json"]
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil || len(completion) == 0 || len(enrollment) == 0 || v.Account != s.inputs.Account || v.ApplyOperationID != op || v.ApplyCompletionSHA256 != backupHash(completion) || v.EnrollmentSHA256 != backupHash(enrollment) || !v.Observation.MatchesOriginal(h.grant, desired, h.receipt, v.CreatedAt.Add(-time.Minute), v.CreatedAt) {
		return fail()
	}
	return request, nil
}

func openOriginalApplicationRotation(parent context.Context, h *ApplicationHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, clock func() time.Time, read growthGuestReads) (*ApplicationRotationHost, error) {
	fail := func() (*ApplicationRotationHost, error) { return nil, errApplicationHistory }
	if parent == nil || parent.Err() != nil || clock == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil {
		return fail()
	}
	started := clock().UTC()
	if !applicationHistoryAccessMatches(h, access, started) {
		return fail()
	}
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	target := *access.ControlRead
	access.ControlRead = &target
	hostKey := bytes.Clone(access.HostKey.Marshal())
	request, err := applicationRotationHistoryRequest(h, public, signed, started)
	if err != nil {
		return fail()
	}
	until := access.ExpiresAt
	if request.Review.ValidUntil.Before(until) {
		until = request.Review.ValidUntil
	}
	admissionUntil := until
	if request.ValidUntil.Before(admissionUntil) {
		admissionUntil = request.ValidUntil
	}
	admission, stopAdmission := context.WithDeadline(withFreshReads(parent), admissionUntil)
	defer stopAdmission()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := admission.Err() == nil && !now.Before(last) && now.Before(admissionUntil) && applicationHistoryAccessMatches(h, access, now)
		last = now
		return ok
	}
	s := h.source
	number, err := read.identity(admission)
	if err != nil || number != s.number || !current() {
		return fail()
	}
	profile, err := read.profile(admission)
	if err != nil || !current() || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) || profile.Username() != access.User || profile.observedAt.Before(started) {
		return fail()
	}
	pinTarget := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	pin, err := read.pin(admission, pinTarget)
	if err != nil || !current() || !pin.FreshFor(pinTarget, last) || pin.observedAt.Before(started) {
		return fail()
	}
	key, err := pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), hostKey) {
		return fail()
	}
	access.HostKey = key
	for _, bound := range []time.Time{pin.validUntil, profile.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !last.Before(until) {
		return fail()
	}
	access.ExpiresAt = until
	ctx, cancel := context.WithDeadline(parent, until)
	stop := context.AfterFunc(admission, cancel)
	defer stop()
	state := &applicationRotationHostState{ctx: ctx, cancel: cancel, public: public, signed: signed, request: request, history: h, access: access, pin: pin, target: pinTarget, profile: profile, clock: clock, identity: read.identity, until: until, last: last}
	result := &ApplicationRotationHost{state}
	good := false
	defer func() {
		if !good {
			_ = result.Close()
		}
	}()
	conn, err := read.connect(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return fail()
	}
	if !state.current() || !current() {
		_ = conn.Close()
		return fail()
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		_ = conn.Close()
		return fail()
	}
	state.wire, err = hosttransport.OpenApplicationRotation(ctx, conn, access, h.grant, desired, h.receipt, public, signed)
	if err != nil || !state.current() || !current() {
		return fail()
	}
	number, err = read.identity(admission)
	if err != nil || number != s.number || !state.current() || !current() {
		return fail()
	}
	good = true
	return result, nil
}

func (s *applicationRotationHostState) current() bool {
	now := s.clock().UTC()
	if s.closed || s.ctx.Err() != nil || now.Before(s.last) || !now.Before(s.until) || !applicationHistoryAccessMatches(s.history, s.access, now) || !s.pin.FreshFor(s.target, now) || !s.profile.FreshFor(s.history.source.inputs.Account, s.history.source.inputs.Project, now) {
		return false
	}
	s.last = now
	return true
}
func (s *applicationRotationHostState) refuse() error {
	s.closed = true
	s.signed, s.recovery = nil, nil
	s.collected = nil
	s.cancel()
	if s.wire != nil {
		_ = s.wire.Close()
	}
	return errApplicationHistory
}

func (h *ApplicationRotationHost) Challenge() (hostoperation.ApplicationRotationChallenge, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationChallenge{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() || s.wire == nil {
		return hostoperation.ApplicationRotationChallenge{}, s.refuse()
	}
	result, err := s.wire.Challenge()
	if err != nil || !s.current() {
		return hostoperation.ApplicationRotationChallenge{}, s.refuse()
	}
	return result, nil
}

// ValidUntil is the original provider/access bound, never a renewed deadline.
// Commands must also respect the current signed request's earlier expiry.
func (h *ApplicationRotationHost) ValidUntil() (time.Time, error) {
	if h == nil || h.state == nil {
		return time.Time{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() || s.wire == nil {
		return time.Time{}, s.refuse()
	}
	if _, err := s.wire.Challenge(); err != nil || !s.current() {
		return time.Time{}, s.refuse()
	}
	return s.until, nil
}
func (h *ApplicationRotationHost) DraftCommand(kind string, payload []byte, until time.Time) (hostoperation.ApplicationRotationCommand, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationCommand{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() || s.wire == nil || until.After(s.until) {
		return hostoperation.ApplicationRotationCommand{}, s.refuse()
	}
	result, err := s.wire.DraftCommand(kind, payload, until)
	if err != nil || !s.current() {
		return hostoperation.ApplicationRotationCommand{}, s.refuse()
	}
	return result, nil
}

// Exchange brackets each host command with fresh project identity and unchanged
// local history. validate checks receipt semantics only and must not call this
// session or perform effects. Only a successful return exposes accepted evidence.
func (h *ApplicationRotationHost) Exchange(ctx context.Context, signed []byte, validate func(context.Context, hostoperation.ApplicationRotationCommandResult) error) (hostoperation.ApplicationRotationCommandResult, error) {
	return h.exchange(ctx, signed, validate, false)
}
func (h *ApplicationRotationHost) Finish(ctx context.Context, signed []byte) error {
	_, err := h.exchange(ctx, signed, nil, true)
	return err
}
func (h *ApplicationRotationHost) exchange(parent context.Context, signed []byte, validate func(context.Context, hostoperation.ApplicationRotationCommandResult) error, finish bool) (hostoperation.ApplicationRotationCommandResult, error) {
	if h == nil || h.state == nil {
		return hostoperation.ApplicationRotationCommandResult{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationCommandResult, error) {
		return hostoperation.ApplicationRotationCommandResult{}, s.refuse()
	}
	if parent == nil || parent.Err() != nil || !s.current() || s.wire == nil || (!finish && validate == nil) {
		return fail()
	}
	signed = bytes.Clone(signed)
	command, _, err := hostoperation.VerifyApplicationRotationCommand(signed, s.public, s.clock().UTC())
	if err != nil || command.ValidUntil.After(s.until) {
		return fail()
	}
	var next hostoperation.ApplicationRotationRequest
	if command.Kind == "refresh" {
		next, err = applicationRotationHistoryRequest(s.history, s.public, command.Payload, s.clock().UTC())
		if err != nil {
			return fail()
		}
	}
	ctx, cancel := context.WithDeadline(s.ctx, command.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	currentCommand := func() bool {
		if !s.current() || ctx.Err() != nil {
			return false
		}
		// History checks read local files. Sample again after those reads so a
		// slow filesystem cannot turn an expired command into accepted evidence.
		now := s.clock().UTC()
		if now.Before(s.last) || !now.Before(command.ValidUntil) {
			return false
		}
		s.last = now
		return true
	}
	number, err := s.identity(withFreshReads(ctx))
	if err != nil || number != s.history.source.number || !currentCommand() {
		return fail()
	}
	var result hostoperation.ApplicationRotationCommandResult
	var recovery hostoperation.ApplicationRotationRecoveryObservation
	if finish {
		err = s.wire.Finish(ctx, signed)
	} else {
		result, err = s.wire.Exchange(ctx, signed, func(ctx context.Context, r hostoperation.ApplicationRotationCommandResult) error {
			if !currentCommand() {
				return errApplicationHistory
			}
			if command.Kind == "recovery" && (!canonicalGrowthRecord(r.Receipt, &recovery) || !s.recoveryMatches(recovery, command.IssuedAt, r.CompletedAt, s.clock().UTC())) {
				return errApplicationHistory
			}
			// The external semantic validator receives its own bytes; mutating
			// them cannot alter either retained recovery or the transport chain.
			r.Receipt = bytes.Clone(r.Receipt)
			if err := validate(ctx, r); err != nil {
				return errApplicationHistory
			}
			if !currentCommand() {
				return errApplicationHistory
			}
			return nil
		})
	}
	if err != nil || !currentCommand() {
		return fail()
	}
	number, err = s.identity(withFreshReads(ctx))
	if err != nil || number != s.history.source.number || !currentCommand() {
		return fail()
	}
	if finish {
		s.closed = true
		s.signed, s.recovery = nil, nil
		s.collected = nil
		s.cancel()
	} else {
		switch command.Kind {
		case "begin", "controller-evidence":
			s.recovery = nil
			s.collected = nil
		case "refresh":
			s.request, s.signed, s.recovery = next, bytes.Clone(command.Payload), nil
			s.collected = nil
		case "recovery":
			if !s.recoveryMatches(recovery, command.IssuedAt, result.CompletedAt, s.clock().UTC()) {
				return fail()
			}
			s.recovery = &recovery
			s.collected = nil
		}
	}
	return result, nil
}
func (h *ApplicationRotationHost) Close() error {
	if h == nil || h.state == nil {
		return nil
	}
	s := h.state
	s.cancel()
	if s.wire != nil {
		_ = s.wire.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.signed, s.recovery = nil, nil
	s.collected = nil
	return nil
}

// The report is accepted only from the current authenticated command exchange.
// These checks bind its identity and age; the host's native recovery checks and
// the caller's stage-specific validator remain required independently.
func (s *applicationRotationHostState) recoveryMatches(r hostoperation.ApplicationRotationRecoveryObservation, started, completed, now time.Time) bool {
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(s.signed, &envelope) || r.Schema != "HostApplicationRotationRecoveryV1" || r.RequestSHA256 != backupHash(envelope.Request) || r.OperationID != s.request.Review.OperationID || r.AuthorizationSHA256 != s.history.grant.SHA256() {
		return false
	}
	return iamValidUTC(r.ObservedAt) && iamValidUTC(r.ValidUntil) && !r.ObservedAt.Before(started) && !r.ObservedAt.After(completed) && !completed.After(now) && now.Before(r.ValidUntil) && !r.ValidUntil.After(s.request.ValidUntil) && !r.ValidUntil.After(r.ObservedAt.Add(30*time.Second))
}

// OpenOriginalApplicationRotation issues no grants or credentials. The caller
// supplies approved/journaled SSH access and retains continuous owner context.
func (c *ReadClient) OpenOriginalApplicationRotation(ctx context.Context, h *ApplicationHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte) (*ApplicationRotationHost, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !applicationHistoryAccessMatches(h, access, c.clock().UTC()) {
		return nil, errApplicationHistory
	}
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	target := *access.ControlRead
	access.ControlRead = &target
	runtime, err := c.sdkRuntime(withFreshReads(ctx))
	if err != nil {
		return nil, errApplicationHistory
	}
	s := h.source
	return openOriginalApplicationRotation(ctx, h, access, public, signed, c.clock, growthGuestReads{
		identity: func(ctx context.Context) (string, error) {
			identity, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: s.inputs.Account, project: s.inputs.Project})
			return identity.projectNumber, err
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: func(ctx context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return c.ObserveBootstrapHostKey(ctx, t)
		},
		connect: func(ctx context.Context) (net.Conn, error) {
			return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.host.Zone, s.host.Instance.Name}, access.ExpiresAt)
		},
	})
}
