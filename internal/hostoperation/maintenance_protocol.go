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

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// maintenanceProtocol authenticates each fixed command from the enrolled
// maintenance stream before its concrete host method can run. The controller
// must separately retain approval, continuous ownership and provider custody.
type maintenanceProtocol struct {
	mu            sync.Mutex
	root          *os.Root
	key           ed25519.PublicKey
	keyInfo       os.FileInfo
	pin           string
	request       ParsedMaintenanceRequest
	challenge     MaintenanceChallenge
	previous      string
	sequence      uint64
	stage         int
	failed        bool
	session       *maintenanceSession
	resumeMode    bool
	resumeSession *maintenanceResumeSession
	resumeProbes  int
	execute       func(context.Context, MaintenanceCommand) (any, error)
}

func newMaintenanceProtocol(root *os.Root, releaseKey []byte, version, pin string, signed []byte, now time.Time) (*maintenanceProtocol, error) {
	request, err := VerifyMaintenanceEnvelope(root, pin, signed, now)
	if err != nil || (request.review.Action != "stop" && request.review.Action != "restart") || !request.review.PITREnabled {
		return nil, ErrMaintenanceRequest
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize || maintenanceDigest(key) != pin {
		return nil, ErrMaintenanceRequest
	}
	info, err := root.Lstat("controller-session.pub")
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrMaintenanceRequest
	}
	challenge := MaintenanceChallenge{"HostMaintenanceChallengeV1", request.review.OperationID, request.SHA256(), hex.EncodeToString(nonce[:]), now, request.request.ValidUntil}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	p := &maintenanceProtocol{root: root, key: key, keyInfo: info, pin: pin, request: request, challenge: challenge, previous: maintenanceDigest(raw)}
	trustedReleaseKey := append([]byte(nil), releaseKey...)
	p.execute = timedMaintenanceCommand(func(ctx context.Context, command MaintenanceCommand) (any, error) {
		return p.executeHost(ctx, trustedReleaseKey, version, command)
	})
	return p, nil
}

func (p *maintenanceProtocol) keyUnchanged() bool {
	info, err := p.root.Lstat("controller-session.pub")
	if err != nil || !os.SameFile(info, p.keyInfo) {
		return false
	}
	key, err := readEnrollmentFile(p.root, "controller-session.pub", ed25519.PublicKeySize)
	return err == nil && maintenanceDigest(key) == p.pin
}

// dispatch serializes commands and refuses pipelining by binding the preceding
// result digest. A refresh can extend only the same still-live acquisition.
// Failure is terminal for this in-memory protocol; journal bytes cannot resume it.
func (p *maintenanceProtocol) dispatch(ctx context.Context, raw []byte) (MaintenanceCommandResult, error) {
	if p == nil {
		return MaintenanceCommandResult{}, ErrMaintenanceRequest
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fail := func() (MaintenanceCommandResult, error) {
		p.loseAuthority()
		return MaintenanceCommandResult{}, ErrMaintenanceRequest
	}
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || p.failed || p.execute == nil || !p.request.fresh(now) || !p.keyUnchanged() {
		return fail()
	}
	verify := VerifyMaintenanceCommand
	if p.resumeMode {
		verify = VerifyMaintenanceResumeCommand
	}
	command, digest, err := verify(raw, p.key, now)
	if err != nil || command.OperationID != p.request.review.OperationID || command.RequestSHA256 != p.request.SHA256() ||
		command.ChallengeNonce != p.challenge.Nonce || command.Sequence != p.sequence+1 || command.PreviousSHA256 != p.previous ||
		command.IssuedAt.Before(p.challenge.IssuedAt) || command.ValidUntil.After(p.request.request.ValidUntil) || !p.accepts(command.Kind) {
		return fail()
	}
	var next ParsedMaintenanceRequest
	if command.Kind == "refresh" {
		next, err = VerifyMaintenanceEnvelope(p.root, p.pin, command.Payload, now)
		if err != nil || !validMaintenanceRefresh(p.request, next, now) {
			return fail()
		}
	}
	stageCtx, cancel := context.WithDeadline(ctx, command.ValidUntil)
	defer cancel()
	receipt, err := p.execute(stageCtx, command)
	completed := walltime.Now()
	if err != nil || stageCtx.Err() != nil || completed.Before(now) || !completed.Before(command.ValidUntil) || !p.request.fresh(completed) || !p.keyUnchanged() {
		return fail()
	}
	if command.Kind == "refresh" {
		if !validMaintenanceRefresh(p.request, next, completed) {
			return fail()
		}
		p.request = next
	}
	pending := false
	if p.resumeMode && command.Kind == "resume-recovered-health" {
		probe, ok := receipt.(maintenanceResumeHealthProbe)
		if !ok || probe.Pending != (probe.Health == nil) || p.resumeProbes >= vmmaintenance.MaxRecoveryProbes {
			return fail()
		}
		p.resumeProbes++
		pending = probe.Pending
	}
	document, err := json.Marshal(receipt)
	if err != nil || len(document) == 0 || len(document) > 16384 {
		return fail()
	}
	result := MaintenanceCommandResult{"HostMaintenanceCommandResultV1", command.OperationID, p.request.SHA256(), p.challenge.Nonce,
		command.Sequence, digest, command.Kind, document, completed}
	if p.resumeMode {
		result.Schema = "HostMaintenanceResumeCommandResultV1"
	}
	resultRaw, err := json.Marshal(result)
	if err != nil {
		return fail()
	}
	p.previous, p.sequence = maintenanceDigest(resultRaw), command.Sequence
	if command.Kind != "refresh" && !pending {
		p.stage++
	}
	return result, nil
}

func (p *maintenanceProtocol) accepts(kind string) bool {
	if p.resumeMode {
		return MaintenanceResumeCommandAllowed(p.stage, kind) &&
			(kind != "resume-recovered-health" || p.resumeProbes < vmmaintenance.MaxRecoveryProbes)
	}
	return MaintenanceCommandAllowed(p.stage, kind)
}

// MaintenanceCommandAllowed describes wire ordering only; it grants no host or
// provider authority. Both peers use this fixed sequence.
func MaintenanceCommandAllowed(stage int, kind string) bool {
	if kind == "refresh" {
		return stage > 0 && stage < 9
	}
	stages := [...]string{"begin", "pause-pitr", "drain-pitr", "bridge-pitr", "pitr-bytes", "route-bytes", "provider-boundary", "stop-services", "stop-engine", "finish"}
	return stage >= 0 && stage < len(stages) && kind == stages[stage]
}

// Caller holds p.mu. Closing capabilities never clears the durable fence.
func (p *maintenanceProtocol) loseAuthority() {
	p.failed = true
	if p.resumeSession != nil {
		p.resumeSession.close()
		p.resumeSession = nil
	}
	if p.session != nil {
		p.session.mu.Lock()
		p.session.failed = true
		p.session.mu.Unlock()
		p.session.close()
		p.session = nil
	}
}

func (p *maintenanceProtocol) close() {
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.loseAuthority()
	}
}

func (p *maintenanceProtocol) executeHost(ctx context.Context, releaseKey []byte, version string, command MaintenanceCommand) (any, error) {
	if command.Kind == "begin" {
		if p.session != nil {
			return nil, ErrMaintenanceRequest
		}
		session, err := beginRunningMaintenance(ctx, p.root, releaseKey, version, p.pin, p.request)
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		p.session = session
		return session.intent, nil
	}
	s := p.session
	if s == nil {
		return nil, ErrMaintenanceRequest
	}
	switch command.Kind {
	case "refresh":
		next, err := VerifyMaintenanceEnvelope(p.root, p.pin, command.Payload, walltime.Now())
		if err != nil || s.refresh(ctx, next) != nil {
			return nil, ErrMaintenanceRequest
		}
		return s.refreshFiles[len(s.refreshFiles)-1].data, nil
	case "pause-pitr":
		return s.pausePITR(ctx)
	case "drain-pitr":
		return s.observePITRDrain(ctx)
	case "bridge-pitr":
		return s.observePITRBridge(ctx)
	case "pitr-bytes":
		var receipt PITRByteVerification
		var bridge maintenanceBridgeRecord
		if !decodeExactMaintenance(command.Payload, &receipt) || s.bridgeFile == nil || !decodeAutomationRecord(s.bridgeFile.data, &bridge) ||
			s.recordPITRBytes(ctx, bridge.Input, receipt) != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			SHA256 string `json:"sha256"`
		}{maintenanceDigest(s.bytesFile.data)}, nil
	case "route-bytes":
		receipt, err := vmmaintenance.ParseRouteBytes(command.Payload, walltime.Now())
		if err != nil || s.recordRouteBytes(ctx, receipt) != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			SHA256 string `json:"sha256"`
		}{maintenanceDigest(s.routeBytesFile.data)}, nil
	case "provider-boundary":
		receipt, err := vmmaintenance.ParseProviderBoundary(command.Payload, walltime.Now())
		if err != nil || s.recordProviderBoundary(ctx, receipt) != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			SHA256 string `json:"sha256"`
		}{maintenanceDigest(s.providerBoundaryFile.data)}, nil
	case "stop-services":
		return s.stopServices(ctx)
	case "stop-engine":
		return s.stopEngine(ctx)
	case "finish":
		seal, err := s.finishStoppedMaintenance(ctx)
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			Schema        string `json:"schema"`
			JournalSHA256 string `json:"journalSHA256"`
		}{"HostMaintenanceSessionFinishedV1", seal}, nil
	default:
		return nil, ErrMaintenanceRequest
	}
}
