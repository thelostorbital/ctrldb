// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// applicationRotationProtocol owns a single retained native session. The only
// injectable executor is private to package tests; public admission always uses
// concrete native custody. No command changes passwords or publishes secrets.
type applicationRotationProtocol struct {
	mu        sync.Mutex
	ctx       context.Context
	root      *os.Root
	key       ed25519.PublicKey
	keyInfo   os.FileInfo
	pin       string
	signed    []byte
	request   ParsedApplicationRotationRequest
	challenge ApplicationRotationChallenge
	previous  string
	sequence  uint64
	stage     int
	failed    bool
	session   *ApplicationRotationCustody
	execute   func(context.Context, ApplicationRotationCommand) (any, error)
}

func newApplicationRotationProtocol(root *os.Root, releaseKey []byte, version, pin string, signed []byte, now time.Time) (*applicationRotationProtocol, error) {
	request, err := VerifyApplicationRotationEnvelope(root, pin, signed, now)
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize || maintenanceDigest(key) != pin {
		return nil, ErrApplicationRotationRequest
	}
	info, err := root.Lstat("controller-session.pub")
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrApplicationRotationRequest
	}
	challenge := ApplicationRotationChallenge{"HostApplicationRotationChallengeV1", request.request.Review.OperationID, request.SHA256(), hex.EncodeToString(nonce[:]), now, request.request.ValidUntil}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	p := &applicationRotationProtocol{root: root, key: key, keyInfo: info, pin: pin, signed: append([]byte(nil), signed...), request: request, challenge: challenge, previous: maintenanceDigest(raw)}
	trustedReleaseKey := append([]byte(nil), releaseKey...)
	p.execute = func(ctx context.Context, command ApplicationRotationCommand) (any, error) {
		return p.executeHost(ctx, trustedReleaseKey, version, command)
	}
	return p, nil
}

func (p *applicationRotationProtocol) keyUnchanged() bool {
	if p.root == nil {
		return false
	}
	info, err := p.root.Lstat("controller-session.pub")
	if err != nil || !os.SameFile(info, p.keyInfo) {
		return false
	}
	key, err := readEnrollmentFile(p.root, "controller-session.pub", ed25519.PublicKeySize)
	return err == nil && maintenanceDigest(key) == p.pin
}

func (p *applicationRotationProtocol) dispatch(ctx context.Context, raw []byte) (ApplicationRotationCommandResult, error) {
	if p == nil {
		return ApplicationRotationCommandResult{}, ErrApplicationRotationRequest
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fail := func() (ApplicationRotationCommandResult, error) {
		p.loseAuthority()
		return ApplicationRotationCommandResult{}, ErrApplicationRotationRequest
	}
	now := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || p.failed || p.execute == nil || !p.request.fresh(now) || !p.keyUnchanged() {
		return fail()
	}
	command, digest, err := VerifyApplicationRotationCommand(raw, p.key, now)
	if err != nil || command.OperationID != p.request.request.Review.OperationID || command.RequestSHA256 != p.request.SHA256() || command.ChallengeNonce != p.challenge.Nonce || command.Sequence != p.sequence+1 || command.PreviousSHA256 != p.previous || command.IssuedAt.Before(p.challenge.IssuedAt) || command.ValidUntil.After(p.request.request.ValidUntil) || !ApplicationRotationCommandAllowed(p.stage, command.Kind) {
		return fail()
	}
	var next ParsedApplicationRotationRequest
	if command.Kind == "refresh" {
		next, err = VerifyApplicationRotationEnvelope(p.root, p.pin, command.Payload, now)
		if err != nil || !p.request.CanRefresh(next, now) {
			return fail()
		}
	}
	bounded, cancel := context.WithDeadline(ctx, command.ValidUntil)
	defer cancel()
	receipt, err := p.execute(bounded, command)
	completed := time.Now().UTC()
	if err != nil || bounded.Err() != nil || completed.Before(now) || !completed.Before(command.ValidUntil) || !p.request.fresh(completed) || !p.keyUnchanged() {
		return fail()
	}
	if command.Kind == "refresh" {
		if !p.request.CanRefresh(next, completed) {
			return fail()
		}
		p.request = next
	}
	document, err := json.Marshal(receipt)
	if err != nil || len(document) == 0 || len(document) > 16384 {
		return fail()
	}
	result := ApplicationRotationCommandResult{"HostApplicationRotationCommandResultV1", command.OperationID, p.request.SHA256(), p.challenge.Nonce, command.Sequence, digest, command.Kind, document, completed}
	resultRaw, err := json.Marshal(result)
	if err != nil {
		return fail()
	}
	p.previous, p.sequence = maintenanceDigest(resultRaw), command.Sequence
	switch command.Kind {
	case "begin", "refresh":
		p.stage = 1
	case "recovery":
		p.stage = 2
	case "controller-evidence":
		p.stage = 3
	case "finish":
		p.loseAuthority()
	}
	return result, nil
}

// ApplicationRotationCommandAllowed specifies wire ordering only. Refresh
// invalidates all prior recovery/evidence; a new recovery invalidates evidence.
// Finishing closes read-only custody and says nothing about rotation completion.
func ApplicationRotationCommandAllowed(stage int, kind string) bool {
	if stage == 0 {
		return kind == "begin"
	}
	if stage < 1 || stage > 3 {
		return false
	}
	switch kind {
	case "revalidate", "refresh", "recovery", "finish":
		return true
	case "controller-evidence":
		return stage == 2
	default:
		return false
	}
}

func (p *applicationRotationProtocol) loseAuthority() {
	p.failed = true
	if p.session != nil {
		_ = p.session.Close()
		p.session = nil
	}
}
func (p *applicationRotationProtocol) close() {
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.loseAuthority()
	}
}

func (p *applicationRotationProtocol) executeHost(ctx context.Context, releaseKey []byte, version string, command ApplicationRotationCommand) (any, error) {
	if command.Kind == "begin" {
		if p.session != nil {
			return nil, ErrApplicationRotationRequest
		}
		session, err := retainEnrolledApplicationRotation(ctx, p.ctx, p.root, releaseKey, version, p.pin, p.signed)
		if err != nil {
			return nil, err
		}
		p.session = session
		return struct {
			RequestSHA256 string `json:"requestSHA256"`
		}{p.request.SHA256()}, nil
	}
	if p.session == nil {
		return nil, ErrApplicationRotationRequest
	}
	switch command.Kind {
	case "revalidate", "finish":
		return nil, p.session.Revalidate(ctx)
	case "recovery":
		return p.session.ObserveRecovery(ctx)
	case "refresh":
		return nil, p.session.Refresh(ctx, command.Payload)
	case "controller-evidence":
		return nil, p.session.AcceptControllerEvidence(ctx, command.Payload)
	default:
		return nil, ErrApplicationRotationRequest
	}
}
