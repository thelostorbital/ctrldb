// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumeHealthProbe struct {
	Pending bool                        `json:"pending"`
	Health  *maintenanceRecoveredHealth `json:"health"`
}

func newMaintenanceResumeProtocol(root *os.Root, releaseKey []byte, version, pin string, signed []byte, now time.Time) (*maintenanceProtocol, error) {
	p, err := newMaintenanceProtocol(root, releaseKey, version, pin, signed, now)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	if p.request.review.Action != "restart" {
		p.close()
		return nil, ErrMaintenanceRequest
	}
	p.resumeMode = true
	p.challenge.Schema = "HostMaintenanceResumeChallengeV1"
	raw, err := json.Marshal(p.challenge)
	if err != nil {
		p.close()
		return nil, ErrMaintenanceRequest
	}
	p.previous = maintenanceDigest(raw)
	trustedReleaseKey, admission := append([]byte(nil), releaseKey...), append([]byte(nil), signed...)
	p.execute = timedMaintenanceCommand(func(ctx context.Context, command MaintenanceCommand) (any, error) {
		return p.executeResumeHost(ctx, trustedReleaseKey, version, admission, command)
	})
	return p, nil
}

// The protocol mutex serializes every method, including refresh and closure.
// Only begin retains native authority; no journal reconstructs capabilities.
func (p *maintenanceProtocol) executeResumeHost(ctx context.Context, releaseKey []byte, version string, admission []byte, command MaintenanceCommand) (any, error) {
	if command.Kind == "resume-begin" {
		if p.resumeSession != nil || p.session != nil {
			return nil, ErrMaintenanceRequest
		}
		s, err := beginMaintenanceResume(ctx, p.root, releaseKey, version, p.pin, admission)
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		p.resumeSession = s
		if s.request.SHA256() != p.request.SHA256() || s.beginJournal(ctx) != nil {
			return nil, ErrMaintenanceRequest
		}
		return MaintenanceResumeBegun{"HostMaintenanceResumeBegunV1", s.request.review.OperationID,
			s.bootID, s.history.seal.StoppedBootID, s.native.proof.SHA256(), s.request.SHA256(),
			maintenanceDigest(s.history.stopped.stopSealFile.data),
			maintenanceDigest(s.journal.records[0].data)}, nil
	}
	s := p.resumeSession
	if s == nil {
		return nil, ErrMaintenanceRequest
	}
	switch command.Kind {
	case "refresh":
		if s.refreshEnvelope(ctx, command.Payload) != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			SHA256 string `json:"sha256"`
		}{maintenanceDigest(s.journal.refreshes[len(s.journal.refreshes)-1].data)}, nil
	case "resume-engine":
		return s.startEngine(ctx)
	case "resume-services":
		return s.resumeServices(ctx)
	case "resume-health":
		return s.observeResumeHealth(ctx)
	case "resume-pitr":
		var proof maintenanceResumeRecovery
		if !decodeExactMaintenance(command.Payload, &proof) {
			return nil, ErrMaintenanceRequest
		}
		return s.resumePITR(ctx, proof)
	case "resume-recovered-health":
		health, pending, err := s.observeRecoveredHealth(ctx)
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		probe := maintenanceResumeHealthProbe{Pending: pending}
		if !pending {
			probe.Health = &health
		}
		return probe, nil
	case "resume-completion-health":
		var proof maintenanceResumeCompletionRecovery
		if !decodeExactMaintenance(command.Payload, &proof) {
			return nil, ErrMaintenanceRequest
		}
		return s.observeCompletionHealth(ctx, proof)
	case "resume-complete-boot":
		return s.completeRecoveredBoot(ctx)
	case "resume-complete":
		return s.finishResumedMaintenance(ctx)
	case "finish":
		// Acknowledge the terminal seal without repeating its write. The
		// controller's command binds the preceding complete result digest.
		if s.revalidate(ctx) != nil || s.journal == nil || len(s.journal.records) != 14 || !s.completionAttempted {
			return nil, ErrMaintenanceRequest
		}
		if _, err := verifyCompletedMaintenanceResume(ctx, s.journal, s.history, s.expected, walltime.Now()); err != nil {
			return nil, ErrMaintenanceRequest
		}
		return struct {
			Schema        string `json:"schema"`
			JournalSHA256 string `json:"journalSHA256"`
		}{"HostMaintenanceResumeSessionFinishedV1", maintenanceDigest(s.journal.records[13].data)}, nil
	default:
		return nil, ErrMaintenanceRequest
	}
}
