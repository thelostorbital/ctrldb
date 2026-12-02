// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ApplicationRotationSession carries separately signed commands on the route
// selected at admission. Ordinary admission remains read-only; lifecycle admission
// permits preparation, publication and independently admitted retirement.
// Copies share one terminal state. It never signs, retries, reconnects or grants
// cloud ownership. The caller must retain its continuous-owner context and journal
// any mutation dispatch; receipt authenticity does not authorize an effect.
type ApplicationRotationSession struct {
	state *applicationRotationTransportState
}
type applicationRotationTransportState struct {
	mu                  sync.Mutex
	wire                *Session
	ctx                 context.Context
	cancel              context.CancelFunc
	expiry              *time.Timer
	grant               *hostoperation.SignedBootAuthorization
	binding             applicationRotationBinding
	challenge           hostoperation.ApplicationRotationChallenge
	previous            string
	sequence            uint64
	stage               int
	lifecycle           bool
	preparationConsumed bool
	last                time.Time
	failed, finished    bool
}

// OpenApplicationRotation owns conn even on refusal. It dispatches only the
// fixed read-only stream behind the original-VM control-read check. The caller
// must supply independently checked original deployment and user history.
func OpenApplicationRotation(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, public ed25519.PublicKey, signed []byte) (*ApplicationRotationSession, error) {
	return openApplicationRotationMode(parent, conn, access, grant, desired, original, public, signed, false)
}

// OpenApplicationRotationLifecycle explicitly selects the V2 lifecycle agent
// route and its distinct challenge. The caller must keep continuous ownership,
// persist mutation dispatch before Exchange, and verify each mutation receipt.
// The ordinary OpenApplicationRotation route never gains mutation capability.
func OpenApplicationRotationLifecycle(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, public ed25519.PublicKey, signed []byte) (*ApplicationRotationSession, error) {
	return openApplicationRotationMode(parent, conn, access, grant, desired, original, public, signed, true)
}

func openApplicationRotationMode(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, public ed25519.PublicKey, signed []byte, lifecycle bool) (*ApplicationRotationSession, error) {
	if conn == nil {
		return nil, errApplicationRotation
	}
	good := false
	defer func() {
		if !good {
			_ = conn.Close()
		}
	}()
	started := time.Now().UTC()
	if parent == nil || parent.Err() != nil {
		return nil, errApplicationRotation
	}
	binding, err := bindApplicationRotationRequest(access, grant, desired, original, public, signed, started)
	if err != nil || lifecycle && binding.request.Review.Schema != "ApplicationRotationReviewV2" {
		return nil, errApplicationRotation
	}
	until := binding.access.ExpiresAt
	if binding.request.Review.ValidUntil.Before(until) {
		until = binding.request.Review.ValidUntil
	}
	ctx, cancel := context.WithDeadline(parent, until)
	state := &applicationRotationTransportState{ctx: ctx, cancel: cancel, grant: grant, binding: binding, last: started, lifecycle: lifecycle}
	result := &ApplicationRotationSession{state}
	defer func() {
		if !good {
			_ = result.Close()
		}
	}()
	agentCommand, challengeSchema := "run-application-rotation-session", "HostApplicationRotationChallengeV1"
	if lifecycle {
		agentCommand, challengeSchema = "run-application-rotation-lifecycle-session", "HostApplicationRotationLifecycleChallengeV1"
	}
	command := "/usr/bin/sudo -n -- " + binding.access.Stack + "/.release-" + binding.access.ReleaseSHA256 + "/ctrldb-agent " + agentCommand + " --stack " + binding.access.Stack + " --session-key-sha256 " + binding.access.SessionKeySHA256
	admissionCtx, stopAdmission := context.WithDeadline(ctx, binding.request.ValidUntil)
	defer stopAdmission()
	// Cancel the whole session if admission stalls; a later handshake cannot
	// revive the expired request. This guard is stopped after the challenge.
	stop := context.AfterFunc(admissionCtx, cancel)
	defer stop()
	wire, err := openCommand(ctx, conn, binding.access, command)
	if err != nil {
		return nil, errApplicationRotation
	}
	state.wire = wire
	if admissionCtx.Err() != nil || !time.Now().UTC().Before(binding.request.ValidUntil) || hostoperation.WriteMaintenanceMessage(wire, binding.signed, hostoperation.MaxApplicationRotationEnvelopeBytes) != nil {
		return nil, errApplicationRotation
	}
	raw, err := hostoperation.ReadMaintenanceMessage(wire, 4096)
	now := time.Now().UTC()
	var challenge hostoperation.ApplicationRotationChallenge
	if err != nil || !decodeMaintenanceTransport(raw, &challenge) || challenge.Schema != challengeSchema || challenge.OperationID != binding.request.Review.OperationID || challenge.RequestSHA256 != binding.parsed.SHA256() || !digestPattern.MatchString(challenge.Nonce) || challenge.Nonce == string(bytes.Repeat([]byte("0"), 64)) || challenge.IssuedAt.Location() != time.UTC || challenge.IssuedAt.Before(started) || challenge.IssuedAt.After(now) || challenge.ValidUntil != binding.request.ValidUntil || admissionCtx.Err() != nil || !now.Before(binding.request.ValidUntil) || now.Before(started) {
		return nil, errApplicationRotation
	}
	state.challenge, state.previous, state.last = challenge, bootstrapDigest(raw), now
	state.binding.signed = nil
	state.expiry = time.AfterFunc(time.Until(binding.request.ValidUntil), cancel)
	good = true
	return result, nil
}

func (s *applicationRotationTransportState) connected() bool {
	if s.wire == nil {
		return false
	}
	select {
	case <-s.wire.done:
		return false
	default:
		return true
	}
}

func (s *applicationRotationTransportState) allows(kind string) bool {
	if kind == "prepare" && s.preparationConsumed {
		return false
	}
	allowed := hostoperation.ApplicationRotationCommandAllowed(s.stage, kind)
	if s.lifecycle {
		allowed = hostoperation.ApplicationRotationLifecycleCommandAllowed(s.stage, kind)
	}
	return allowed && hostoperation.ApplicationRotationCommandMatchesReview(kind, s.binding.request.Review)
}

// Challenge returns the original authenticated challenge for the caller's
// command binding. It is detached public data, never an effect permit.
func (s *ApplicationRotationSession) Challenge() (hostoperation.ApplicationRotationChallenge, error) {
	if s == nil || s.state == nil {
		return hostoperation.ApplicationRotationChallenge{}, errApplicationRotation
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.connected() || !st.fresh(time.Now().UTC()) {
		return hostoperation.ApplicationRotationChallenge{}, st.refuse()
	}
	return st.challenge, nil
}

func (s *applicationRotationTransportState) fresh(now time.Time) bool {
	if s.failed || s.finished || s.ctx.Err() != nil || now.Before(s.last) || now.Before(s.binding.request.IssuedAt) || !now.Before(s.binding.request.ValidUntil) || !now.Before(s.binding.access.ExpiresAt) {
		return false
	}
	s.last = now
	return true
}
func (s *applicationRotationTransportState) refuse() error {
	s.failed = true
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.cancel()
	if s.wire != nil {
		_ = s.wire.Close()
	}
	return errApplicationRotation
}

// DraftCommand returns unsigned bytes for the controller to review and sign. It
// grants no permission and does not consume a stage. Exchange rechecks every
// field against the then-current session before transmitting anything.
func (s *ApplicationRotationSession) DraftCommand(kind string, payload []byte, until time.Time) (hostoperation.ApplicationRotationCommand, error) {
	if s == nil || s.state == nil {
		return hostoperation.ApplicationRotationCommand{}, errApplicationRotation
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	if !st.connected() || !st.fresh(now) || !st.allows(kind) || until.Location() != time.UTC || !now.Before(until) || until.After(st.binding.request.ValidUntil) || until.After(st.binding.access.ExpiresAt) || len(payload) > hostoperation.MaxApplicationRotationEnvelopeBytes || st.sequence >= 256 {
		return hostoperation.ApplicationRotationCommand{}, st.refuse()
	}
	schema := "HostApplicationRotationCommandV1"
	return hostoperation.ApplicationRotationCommand{Schema: schema, OperationID: st.binding.request.Review.OperationID, RequestSHA256: st.binding.parsed.SHA256(), ChallengeNonce: st.challenge.Nonce, Sequence: st.sequence + 1, PreviousSHA256: st.previous, Kind: kind, Payload: bytes.Clone(payload), IssuedAt: now, ValidUntil: until}, nil
}

// Exchange checks the signed command and response envelope. validate must
// independently validate the stage-specific receipt and its evidence; transport
// authenticity alone never turns host claims into provider/recovery authority.
// It runs under this session's gate and must not call methods on the session.
// Any error, cancellation or rejected receipt permanently closes the transport.
func (s *ApplicationRotationSession) Exchange(ctx context.Context, signed []byte, validate func(context.Context, hostoperation.ApplicationRotationCommandResult) error) (hostoperation.ApplicationRotationCommandResult, error) {
	return s.exchange(ctx, signed, validate, false)
}

// Finish requires the separately signed final acknowledgement, EOF without
// trailing data and successful SSH exit. It acknowledges closure of retained
// host custody, not a completed rotation or permission to release cloud ownership.
func (s *ApplicationRotationSession) Finish(ctx context.Context, signed []byte) error {
	_, err := s.exchange(ctx, signed, nil, true)
	return err
}

func (s *ApplicationRotationSession) exchange(parent context.Context, signed []byte, validate func(context.Context, hostoperation.ApplicationRotationCommandResult) error, finish bool) (hostoperation.ApplicationRotationCommandResult, error) {
	if s == nil || s.state == nil {
		return hostoperation.ApplicationRotationCommandResult{}, errApplicationRotation
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationCommandResult, error) {
		return hostoperation.ApplicationRotationCommandResult{}, st.refuse()
	}
	now := time.Now().UTC()
	if parent == nil || parent.Err() != nil || !st.connected() || !st.fresh(now) || (!finish && validate == nil) {
		return fail()
	}
	signed = bytes.Clone(signed)
	verify, resultSchema := hostoperation.VerifyApplicationRotationCommand, "HostApplicationRotationCommandResultV1"
	command, digest, err := verify(signed, st.binding.public, now)
	if err != nil || command.OperationID != st.binding.request.Review.OperationID || command.RequestSHA256 != st.binding.parsed.SHA256() || command.ChallengeNonce != st.challenge.Nonce || command.PreviousSHA256 != st.previous || command.Sequence != st.sequence+1 || command.IssuedAt.Before(st.challenge.IssuedAt) || command.ValidUntil.After(st.binding.request.ValidUntil) || command.ValidUntil.After(st.binding.access.ExpiresAt) || !st.allows(command.Kind) || (command.Kind == "finish") != finish {
		return fail()
	}
	var next applicationRotationBinding
	if command.Kind == "refresh" {
		next, err = bindApplicationRotationRequest(st.binding.access, st.grant, st.binding.desired, st.binding.original, st.binding.public, command.Payload, now)
		if err != nil || !st.binding.parsed.CanRefresh(next.parsed, now) {
			return fail()
		}
	}
	ctx, cancel := context.WithDeadline(st.ctx, command.ValidUntil)
	defer cancel()
	stopCaller := context.AfterFunc(parent, cancel)
	defer stopCaller()
	stop := context.AfterFunc(ctx, st.cancel)
	defer stop()
	if parent.Err() != nil || ctx.Err() != nil || !st.fresh(time.Now().UTC()) || hostoperation.WriteMaintenanceMessage(st.wire, signed, hostoperation.MaxApplicationRotationCommandBytes) != nil {
		return fail()
	}
	if finish {
		var trailing [1]byte
		n, readErr := st.wire.Read(trailing[:])
		if n != 0 || readErr != io.EOF || st.wire.Wait() != nil || ctx.Err() != nil || !st.fresh(time.Now().UTC()) {
			return fail()
		}
		if st.expiry != nil {
			st.expiry.Stop()
		}
		st.finished = true
		st.cancel()
		return hostoperation.ApplicationRotationCommandResult{}, nil
	}
	raw, err := hostoperation.ReadMaintenanceMessage(st.wire, hostoperation.ApplicationRotationResultLimit(command.Kind))
	completed := time.Now().UTC()
	var result hostoperation.ApplicationRotationCommandResult
	expectedRequest := st.binding.parsed.SHA256()
	if command.Kind == "refresh" {
		expectedRequest = next.parsed.SHA256()
	}
	if err != nil || !decodeMaintenanceTransport(raw, &result) || result.Schema != resultSchema || result.OperationID != command.OperationID || result.RequestSHA256 != expectedRequest || result.ChallengeNonce != st.challenge.Nonce || result.Sequence != command.Sequence || result.CommandSHA256 != digest || result.Kind != command.Kind || len(result.Receipt) == 0 || len(result.Receipt) > hostoperation.ApplicationRotationReceiptLimit(command.Kind) || !json.Valid(result.Receipt) || result.CompletedAt.Location() != time.UTC || result.CompletedAt.Before(command.IssuedAt) || result.CompletedAt.After(completed) || !result.CompletedAt.Before(command.ValidUntil) || ctx.Err() != nil || !st.connected() || !st.fresh(completed) {
		return fail()
	}

	detached := result
	detached.Receipt = bytes.Clone(result.Receipt)
	if validate(ctx, detached) != nil || ctx.Err() != nil || !st.connected() || !st.fresh(time.Now().UTC()) {
		return fail()
	}
	if command.Kind == "refresh" {
		if !st.binding.parsed.CanRefresh(next.parsed, time.Now().UTC()) || st.expiry == nil || !st.expiry.Stop() {
			return fail()
		}
		next.signed = nil
		st.binding = next
		st.expiry = time.AfterFunc(time.Until(next.request.ValidUntil), st.cancel)
	}
	switch command.Kind {
	case "begin", "refresh", "publication", "handover", "publish":
		st.stage = 1
	case "recovery":
		st.stage = 2
	case "controller-evidence":
		st.stage = 3
	case "restart-acknowledgement":
		st.stage = 4
	case "retirement-evidence":
		st.stage = 5
	case "grace-delegation":
		st.stage = 6
	case "prepare":
		st.stage = 8
		st.preparationConsumed = true
	case "schedule-grace", "retire-now":
		st.stage = 7
	}
	st.previous, st.sequence = bootstrapDigest(raw), command.Sequence
	return result, nil
}

func (s *ApplicationRotationSession) Close() error {
	if s == nil || s.state == nil {
		return nil
	}
	st := s.state
	// Revoke first so Close can interrupt an Exchange blocked while holding mu.
	st.cancel()
	if st.wire != nil {
		_ = st.wire.Close()
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.expiry != nil {
		st.expiry.Stop()
	}
	st.failed = true
	return nil
}
