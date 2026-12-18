// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// MaintenanceSession carries already approved, separately signed commands.
// Copies share one terminal state. It never signs, retries, reconnects or grants
// cloud ownership. The caller must retain its continuous-owner context and
// durably record each command before Exchange can expose its host effect.
type MaintenanceSession struct{ state *maintenanceTransportState }
type maintenanceTransportState struct {
	mu               sync.Mutex
	wire             *Session
	ctx              context.Context
	cancel           context.CancelFunc
	expiry           *time.Timer
	grant            *hostoperation.SignedBootAuthorization
	binding          maintenanceRequestBinding
	challenge        hostoperation.MaintenanceChallenge
	previous         string
	sequence         uint64
	stage            int
	last             time.Time
	failed, finished bool
	resume           bool
	probes           int
	// until ends the stream. The login certificate is checked when the
	// stream opens; an open, authenticated stream may outlive it (owner
	// decision 2026-12-05) up to the caller's limit, at most vmmaintenance.MaxRestartDuration.
	until time.Time
}

// OpenMaintenance owns conn even on refusal. It dispatches only the fixed
// signed agent stream behind the original-VM control-read permission check.
// Receiving its challenge does not create a maintenance fence or host effect.
// access must be valid when the stream opens; the stream ends at until.
func OpenMaintenance(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, public ed25519.PublicKey, signed []byte, until time.Time) (*MaintenanceSession, error) {
	return openMaintenance(parent, conn, access, grant, public, signed, until, false)
}

// OpenMaintenanceResume opens only the fixed post-restart agent stream.
// The original enrollment, VM identity and restart review remain mandatory;
// this transport grants no native recovery or cloud mutation authority.
func OpenMaintenanceResume(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, public ed25519.PublicKey, signed []byte, until time.Time) (*MaintenanceSession, error) {
	return openMaintenance(parent, conn, access, grant, public, signed, until, true)
}

func openMaintenance(parent context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, public ed25519.PublicKey, signed []byte, streamUntil time.Time, resume bool) (*MaintenanceSession, error) {
	if conn == nil {
		return nil, errMaintenanceAdmission
	}
	good := false
	defer func() {
		if !good {
			_ = conn.Close()
		}
	}()
	started := time.Now().UTC()
	if parent == nil || parent.Err() != nil {
		return nil, errMaintenanceAdmission
	}
	binding, err := bindMaintenanceRequest(access, grant, public, signed, started, vmmaintenance.MaxRestartDuration)
	if err != nil || !binding.review.PITREnabled || (resume && binding.review.Action != "restart") {
		return nil, errMaintenanceAdmission
	}
	if streamUntil.Location() != time.UTC || !started.Before(streamUntil) || streamUntil.After(started.Add(vmmaintenance.MaxRestartDuration)) {
		return nil, errMaintenanceAdmission
	}
	until := streamUntil
	if binding.review.ValidUntil.Before(until) {
		until = binding.review.ValidUntil
	}
	ctx, cancel := context.WithDeadline(parent, until)
	state := &maintenanceTransportState{ctx: ctx, cancel: cancel, grant: grant, binding: binding, last: started, resume: resume, until: until}
	result := &MaintenanceSession{state}
	defer func() {
		if !good {
			_ = result.Close()
		}
	}()
	agentCommand, challengeSchema := "run-maintenance-session", "HostMaintenanceChallengeV1"
	if resume {
		agentCommand, challengeSchema = "run-maintenance-resume-session", "HostMaintenanceResumeChallengeV1"
	}
	command := "/usr/bin/sudo -n -- " + binding.access.Stack + "/.release-" + binding.access.ReleaseSHA256 + "/ctrldb-agent " + agentCommand + " --stack " + binding.access.Stack + " --session-key-sha256 " + binding.access.SessionKeySHA256
	admissionCtx, stopAdmission := context.WithDeadline(ctx, binding.request.ValidUntil)
	defer stopAdmission()
	// Cancel the whole session if admission stalls; a later handshake cannot
	// revive the expired request. This guard is stopped after the challenge.
	stop := context.AfterFunc(admissionCtx, cancel)
	defer stop()
	// The login certificate authenticates the connection (checked by
	// openCommand now); the open stream then lasts until its own limit, not
	// the certificate's expiry (owner decision 2026-12-05).
	streamAccess := binding.access
	streamAccess.ExpiresAt = until
	wire, err := openCommand(ctx, conn, streamAccess, command)
	if err != nil {
		return nil, errMaintenanceAdmission
	}
	state.wire = wire
	if admissionCtx.Err() != nil || !time.Now().UTC().Before(binding.request.ValidUntil) || hostoperation.WriteMaintenanceMessage(wire, binding.signed, hostoperation.MaxMaintenanceEnvelopeBytes) != nil {
		return nil, errMaintenanceAdmission
	}
	raw, err := hostoperation.ReadMaintenanceMessage(wire, 4096)
	now := time.Now().UTC()
	var challenge hostoperation.MaintenanceChallenge
	if err != nil || !decodeMaintenanceTransport(raw, &challenge) || challenge.Schema != challengeSchema || challenge.OperationID != binding.review.OperationID || challenge.RequestSHA256 != binding.parsed.SHA256() || !digestPattern.MatchString(challenge.Nonce) || challenge.Nonce == string(bytes.Repeat([]byte("0"), 64)) || challenge.IssuedAt.Location() != time.UTC || challenge.IssuedAt.Before(started) || challenge.IssuedAt.After(now) || challenge.ValidUntil != binding.request.ValidUntil || admissionCtx.Err() != nil || !now.Before(binding.request.ValidUntil) || now.Before(started) {
		return nil, errMaintenanceAdmission
	}
	state.challenge, state.previous, state.last = challenge, bootstrapDigest(raw), now
	state.binding.signed = nil
	state.expiry = time.AfterFunc(time.Until(binding.request.ValidUntil), cancel)
	good = true
	return result, nil
}

func decodeMaintenanceTransport(raw []byte, value any) bool {
	if len(raw) == 0 || json.Unmarshal(raw, value) != nil {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}

func (s *maintenanceTransportState) connected() bool {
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

func (s *maintenanceTransportState) allows(kind string) bool {
	if s.resume {
		return hostoperation.MaintenanceResumeCommandAllowed(s.stage, kind) &&
			(kind != "resume-recovered-health" || s.probes < 64)
	}
	return hostoperation.MaintenanceCommandAllowed(s.stage, kind)
}

// Challenge returns the original authenticated challenge for the caller's
// durable command journal. It is detached public data, never an effect permit.
func (s *MaintenanceSession) Challenge() (hostoperation.MaintenanceChallenge, error) {
	if s == nil || s.state == nil {
		return hostoperation.MaintenanceChallenge{}, errMaintenanceAdmission
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.connected() || !st.fresh(time.Now().UTC()) {
		return hostoperation.MaintenanceChallenge{}, st.refuse()
	}
	return st.challenge, nil
}

func (s *maintenanceTransportState) fresh(now time.Time) bool {
	if s.failed || s.finished || s.ctx.Err() != nil || now.Before(s.last) || now.Before(s.binding.request.IssuedAt) || !now.Before(s.binding.request.ValidUntil) || !now.Before(s.until) {
		return false
	}
	s.last = now
	return true
}
func (s *maintenanceTransportState) refuse() error {
	s.failed = true
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.cancel()
	if s.wire != nil {
		_ = s.wire.Close()
	}
	return errMaintenanceAdmission
}

// DraftCommand returns unsigned bytes to review, durably record and sign. It
// grants no permission and does not consume a stage. Exchange rechecks every
// field against the then-current session before transmitting anything.
func (s *MaintenanceSession) DraftCommand(kind string, payload []byte, until time.Time) (hostoperation.MaintenanceCommand, error) {
	if s == nil || s.state == nil {
		return hostoperation.MaintenanceCommand{}, errMaintenanceAdmission
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	step := 0
	switch {
	case !st.connected() && errors.Is(st.ctx.Err(), context.DeadlineExceeded):
		step = 109 // the stream's deadline passed
	case !st.connected() && st.ctx.Err() != nil:
		step = 110 // the stream was cancelled (request expiry, caller or refusal)
	case !st.connected():
		step = 101 // the remote command or connection ended
	case !st.fresh(now):
		step = 102
	case !st.allows(kind):
		step = 103
	case until.Location() != time.UTC:
		step = 104
	case !now.Before(until):
		step = 105
	case until.After(st.binding.request.ValidUntil):
		step = 106
	case until.After(st.until):
		step = 107
	case len(payload) > hostoperation.MaxMaintenanceEnvelopeBytes:
		step = 108
	}
	if step != 0 {
		return hostoperation.MaintenanceCommand{}, MaintenanceStepError{st.refuse(), step}
	}
	schema := "HostMaintenanceCommandV1"
	if st.resume {
		schema = "HostMaintenanceResumeCommandV1"
	}
	return hostoperation.MaintenanceCommand{Schema: schema, OperationID: st.binding.review.OperationID, RequestSHA256: st.binding.parsed.SHA256(), ChallengeNonce: st.challenge.Nonce, Sequence: st.sequence + 1, PreviousSHA256: st.previous, Kind: kind, Payload: bytes.Clone(payload), IssuedAt: now, ValidUntil: until}, nil
}

// Exchange checks the signed command and response envelope. validate must
// independently validate the stage-specific receipt and its evidence; transport
// authenticity alone never turns host claims into provider/recovery authority.
// It runs under this session's gate and must not call methods on the session.
// Any error, cancellation or rejected receipt permanently closes the transport.
func (s *MaintenanceSession) Exchange(ctx context.Context, signed []byte, validate func(context.Context, hostoperation.MaintenanceCommandResult) error) (hostoperation.MaintenanceCommandResult, error) {
	return s.exchange(ctx, signed, validate, false)
}

// Finish requires the separately signed final acknowledgement, EOF without
// trailing data and successful SSH exit. It neither clears the host fence nor
// proves a VM operation or permission to release the cloud owner.
func (s *MaintenanceSession) Finish(ctx context.Context, signed []byte) error {
	_, err := s.exchange(ctx, signed, nil, true)
	return err
}

func (s *MaintenanceSession) exchange(parent context.Context, signed []byte, validate func(context.Context, hostoperation.MaintenanceCommandResult) error, finish bool) (hostoperation.MaintenanceCommandResult, error) {
	if s == nil || s.state == nil {
		return hostoperation.MaintenanceCommandResult{}, errMaintenanceAdmission
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	// Refusals are numbered in source order; the number is fixed text.
	fail := func(step int) (hostoperation.MaintenanceCommandResult, error) {
		return hostoperation.MaintenanceCommandResult{}, MaintenanceStepError{st.refuse(), step}
	}
	now := time.Now().UTC()
	if parent == nil || parent.Err() != nil || !st.connected() || !st.fresh(now) || (!finish && validate == nil) {
		return fail(1)
	}
	signed = bytes.Clone(signed)
	verify, resultSchema := hostoperation.VerifyMaintenanceCommand, "HostMaintenanceCommandResultV1"
	if st.resume {
		verify, resultSchema = hostoperation.VerifyMaintenanceResumeCommand, "HostMaintenanceResumeCommandResultV1"
	}
	command, digest, err := verify(signed, st.binding.public, now)
	if err != nil || command.OperationID != st.binding.review.OperationID || command.RequestSHA256 != st.binding.parsed.SHA256() || command.ChallengeNonce != st.challenge.Nonce || command.PreviousSHA256 != st.previous || command.Sequence != st.sequence+1 || command.IssuedAt.Before(st.challenge.IssuedAt) || command.ValidUntil.After(st.binding.request.ValidUntil) || command.ValidUntil.After(st.until) || !st.allows(command.Kind) || (command.Kind == "finish") != finish {
		return fail(2)
	}
	var next maintenanceRequestBinding
	if command.Kind == "refresh" {
		// The login certificate admitted the open stream; a refresh is bounded
		// by the stream's limit, not the certificate's expiry (owner decision
		// 2026-12-05: an open restart stream may outlive its certificate).
		access := st.binding.access
		access.ExpiresAt = st.until
		next, err = bindMaintenanceRequest(access, st.grant, st.binding.public, command.Payload, now, vmmaintenance.MaxRestartDuration)
		if err != nil || !st.binding.parsed.CanRefresh(next.parsed, now) {
			return fail(3)
		}
	}
	ctx, cancel := context.WithDeadline(st.ctx, command.ValidUntil)
	defer cancel()
	stopCaller := context.AfterFunc(parent, cancel)
	defer stopCaller()
	stop := context.AfterFunc(ctx, st.cancel)
	defer stop()
	if parent.Err() != nil || ctx.Err() != nil || !st.fresh(time.Now().UTC()) || hostoperation.WriteMaintenanceMessage(st.wire, signed, hostoperation.MaxMaintenanceCommandBytes) != nil {
		return fail(4)
	}
	if finish {
		var trailing [1]byte
		n, readErr := st.wire.Read(trailing[:])
		if n != 0 || readErr != io.EOF || st.wire.Wait() != nil || ctx.Err() != nil || !st.fresh(time.Now().UTC()) {
			return fail(5)
		}
		if st.expiry != nil {
			st.expiry.Stop()
		}
		st.finished = true
		st.cancel()
		return hostoperation.MaintenanceCommandResult{}, nil
	}
	raw, err := hostoperation.ReadMaintenanceMessage(st.wire, 32768)
	completed := time.Now().UTC()
	var result hostoperation.MaintenanceCommandResult
	expectedRequest := st.binding.parsed.SHA256()
	if command.Kind == "refresh" {
		expectedRequest = next.parsed.SHA256()
	}
	if err != nil || !decodeMaintenanceTransport(raw, &result) || result.Schema != resultSchema || result.OperationID != command.OperationID || result.RequestSHA256 != expectedRequest || result.ChallengeNonce != st.challenge.Nonce || result.Sequence != command.Sequence || result.CommandSHA256 != digest || result.Kind != command.Kind || len(result.Receipt) == 0 || len(result.Receipt) > 16384 || !json.Valid(result.Receipt) || result.CompletedAt.Location() != time.UTC || result.CompletedAt.Before(command.IssuedAt) || result.CompletedAt.After(completed) || !result.CompletedAt.Before(command.ValidUntil) || ctx.Err() != nil || !st.connected() || !st.fresh(completed) {
		return fail(6)
	}
	pending := false
	if st.resume && command.Kind == "resume-recovered-health" {
		var probe struct {
			Pending bool            `json:"pending"`
			Health  json.RawMessage `json:"health"`
		}
		if !decodeMaintenanceTransport(result.Receipt, &probe) ||
			(probe.Pending && !bytes.Equal(probe.Health, []byte("null"))) ||
			(!probe.Pending && (len(probe.Health) == 0 || probe.Health[0] != '{')) {
			return fail(7)
		}
		pending = probe.Pending
	}
	detached := result
	detached.Receipt = bytes.Clone(result.Receipt)
	if validate(ctx, detached) != nil || ctx.Err() != nil || !st.connected() || !st.fresh(time.Now().UTC()) {
		return fail(8)
	}
	if command.Kind == "refresh" {
		if !st.binding.parsed.CanRefresh(next.parsed, time.Now().UTC()) || st.expiry == nil || !st.expiry.Stop() {
			return fail(9)
		}
		next.signed = nil
		st.binding = next
		st.expiry = time.AfterFunc(time.Until(next.request.ValidUntil), st.cancel)
	} else if !pending {
		st.stage++
	}
	if st.resume && command.Kind == "resume-recovered-health" {
		st.probes++
	}
	st.previous, st.sequence = bootstrapDigest(raw), command.Sequence
	return result, nil
}

func (s *MaintenanceSession) Close() error {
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

// MaintenanceStepError names, by number, the exchange check that refused; it
// carries no host or provider text and still matches the refusal it wraps.
type MaintenanceStepError struct {
	err  error
	Step int
}

func (e MaintenanceStepError) Error() string { return e.err.Error() }
func (e MaintenanceStepError) Unwrap() error { return e.err }
