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

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// applicationRotationProtocol owns a single retained native session. The only
// injectable executor is private to package tests; public admission always uses
// concrete native custody. The distinct lifecycle route permits preparation,
// publication and retirement; the original route remains read-only.
type applicationRotationProtocol struct {
	mu                  sync.Mutex
	ctx                 context.Context
	root                *os.Root
	key                 ed25519.PublicKey
	keyInfo             os.FileInfo
	pin                 string
	signed              []byte
	request             ParsedApplicationRotationRequest
	challenge           ApplicationRotationChallenge
	previous            string
	sequence            uint64
	stage               int
	lifecycle           bool
	preparationConsumed bool
	failed              bool
	session             *ApplicationRotationCustody
	execute             func(context.Context, ApplicationRotationCommand) (any, error)
}

func newApplicationRotationProtocol(root *os.Root, releaseKey []byte, version, pin string, signed []byte, now time.Time) (*applicationRotationProtocol, error) {
	return newApplicationRotationProtocolMode(root, releaseKey, version, pin, signed, now, false)
}

func newApplicationRotationProtocolMode(root *os.Root, releaseKey []byte, version, pin string, signed []byte, now time.Time, lifecycle bool) (*applicationRotationProtocol, error) {
	request, err := VerifyApplicationRotationEnvelope(root, pin, signed, now)
	if err != nil || lifecycle && request.request.Review.Schema != "ApplicationRotationReviewV2" {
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
	if lifecycle {
		challenge.Schema = "HostApplicationRotationLifecycleChallengeV1"
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	p := &applicationRotationProtocol{root: root, key: key, keyInfo: info, pin: pin, signed: append([]byte(nil), signed...), request: request, challenge: challenge, previous: maintenanceDigest(raw), lifecycle: lifecycle}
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
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || p.failed || p.execute == nil || !p.request.fresh(now) || !p.keyUnchanged() {
		return fail()
	}
	command, digest, err := VerifyApplicationRotationCommand(raw, p.key, now)
	if err != nil || command.OperationID != p.request.request.Review.OperationID || command.RequestSHA256 != p.request.SHA256() || command.ChallengeNonce != p.challenge.Nonce || command.Sequence != p.sequence+1 || command.PreviousSHA256 != p.previous || command.IssuedAt.Before(p.challenge.IssuedAt) || command.ValidUntil.After(p.request.request.ValidUntil) || !p.allows(command.Kind) || !ApplicationRotationCommandMatchesReview(command.Kind, p.request.request.Review) {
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
	completed := walltime.Now()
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
	if err != nil || len(document) == 0 || len(document) > ApplicationRotationReceiptLimit(command.Kind) {
		return fail()
	}
	result := ApplicationRotationCommandResult{"HostApplicationRotationCommandResultV1", command.OperationID, p.request.SHA256(), p.challenge.Nonce, command.Sequence, digest, command.Kind, document, completed}
	resultRaw, err := json.Marshal(result)
	if err != nil {
		return fail()
	}
	p.previous, p.sequence = maintenanceDigest(resultRaw), command.Sequence
	switch command.Kind {
	case "begin", "refresh", "publication", "handover", "publish":
		p.stage = 1
	case "recovery":
		p.stage = 2
	case "controller-evidence":
		p.stage = 3
	case "restart-acknowledgement":
		p.stage = 4
	case "retirement-evidence":
		p.stage = 5
	case "grace-delegation":
		p.stage = 6
	case "prepare":
		p.stage = 8
		p.preparationConsumed = true
	case "schedule-grace", "retire-now":
		p.stage = 7
	case "finish":
		p.loseAuthority()
	}
	return result, nil
}

func (p *applicationRotationProtocol) allows(kind string) bool {
	if kind == "prepare" && p.preparationConsumed {
		return false
	}
	if p.lifecycle {
		return ApplicationRotationLifecycleCommandAllowed(p.stage, kind)
	}
	return ApplicationRotationCommandAllowed(p.stage, kind)
}

// ApplicationRotationLifecycleCommandAllowed is confined to the separately
// selected lifecycle stream. A prepared credential permits only publication or
// closure, preserving its exact signed request. Retirement permits only closure.
func ApplicationRotationLifecycleCommandAllowed(stage int, kind string) bool {
	if stage == 8 {
		return kind == "publish" || kind == "finish"
	}
	if kind == "prepare" {
		return stage == 3
	}
	if stage == 7 {
		return kind == "finish"
	}
	if kind == "schedule-grace" {
		return stage == 6
	}
	if kind == "retire-now" {
		return stage == 5
	}
	return ApplicationRotationCommandAllowed(stage, kind)
}

// ApplicationRotationCommandAllowed specifies wire ordering only. Refresh
// invalidates all prior recovery/evidence; a new recovery invalidates evidence.
// Finishing closes read-only custody and says nothing about rotation completion.
func ApplicationRotationCommandAllowed(stage int, kind string) bool {
	if stage == 0 {
		return kind == "begin"
	}
	if stage < 1 || stage > 6 {
		return false
	}
	switch kind {
	case "revalidate", "refresh", "recovery", "publication", "finish":
		return true
	case "grace-delegation":
		return stage == 5
	case "controller-evidence", "retirement-evidence":
		return stage == 2
	case "restart-acknowledgement":
		return stage != 4
	case "handover":
		return stage == 4
	default:
		return false
	}
}

func ApplicationRotationCommandRequiresLifecycle(kind string) bool {
	return kind == "prepare" || kind == "publish" || kind == "publication" || kind == "restart-acknowledgement" || kind == "handover" || kind == "retirement-evidence" || kind == "grace-delegation" || kind == "schedule-grace" || kind == "retire-now"
}

// ApplicationRotationCommandMatchesReview applies policy before dispatch; native
// admission must still verify the independent signed grant and current custody.
func ApplicationRotationCommandMatchesReview(kind string, review ApplicationRotationReview) bool {
	if ApplicationRotationCommandRequiresLifecycle(kind) && review.Schema != "ApplicationRotationReviewV2" {
		return false
	}
	if kind == "grace-delegation" || kind == "schedule-grace" {
		return review.Lifecycle != nil && review.Lifecycle.RetirementMode == "after-grace" && review.Lifecycle.GraceHours == 24
	}
	if kind == "retire-now" {
		return review.Lifecycle != nil && review.Lifecycle.RetirementMode == "lock-now" && review.Lifecycle.GraceHours == 0
	}
	return true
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
	case "publication":
		return p.session.ObservePublication(ctx)
	case "restart-acknowledgement":
		return nil, p.session.AcceptRestartAcknowledgement(ctx, command.Payload)
	case "handover":
		return p.session.ObserveHandover(ctx)
	case "refresh":
		return nil, p.session.Refresh(ctx, command.Payload)
	case "controller-evidence":
		return nil, p.session.AcceptControllerEvidence(ctx, command.Payload)
	case "retirement-evidence":
		return nil, p.session.AcceptRetirementEvidence(ctx, command.Payload)
	case "grace-delegation":
		return nil, p.session.AcceptGraceDelegation(ctx, command.Payload)
	case "prepare", "publish":
		if !p.lifecycle {
			return nil, ErrApplicationRotationRequest
		}
		if command.Kind == "prepare" {
			return p.session.prepareStandby(ctx)
		}
		return p.session.publishPrepared(ctx)
	case "retire-now":
		if !p.lifecycle {
			return nil, ErrApplicationRotationRequest
		}
		return p.session.retireNow(ctx)
	case "schedule-grace":
		if !p.lifecycle {
			return nil, ErrApplicationRotationRequest
		}
		return p.session.scheduleGrace(ctx)
	default:
		return nil, ErrApplicationRotationRequest
	}
}
