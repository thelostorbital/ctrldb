// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// pausePITR retains the acknowledged configuration for the later drain check.
// A pause alone never proves a drained worker or recoverable oplog bytes.
func (s *maintenanceControllerSession) pausePITR(until time.Time) (hostmongo.PBMPITRMaintenanceState, error) {
	if s == nil {
		return hostmongo.PBMPITRMaintenanceState{}, s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.paused != nil {
		s.failed = true
		s.mu.Unlock()
		return hostmongo.PBMPITRMaintenanceState{}, s.refuseReceiptCommand()
	}
	request, started := s.request.SHA256(), s.last
	configuration := s.history.basis.boot.storage.SHA256()
	manifest := s.history.basis.boot.grant.Configuration().ManifestSHA256
	s.mu.Unlock()
	var paused hostmongo.PBMPITRMaintenanceState
	_, err := s.exchange("pause-pitr", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		if ctx.Err() != nil || s.request.SHA256() != request || !canonicalGrowthRecord(result.Receipt, &paused) ||
			!validMaintenancePauseReceipt(paused, configuration, manifest, started, result.CompletedAt) ||
			!validMaintenancePauseReceipt(paused, configuration, manifest, started, s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := paused
		s.paused = &copy
		return nil
	})
	if err != nil {
		return hostmongo.PBMPITRMaintenanceState{}, err
	}
	return paused, nil
}

func validMaintenancePauseReceipt(paused hostmongo.PBMPITRMaintenanceState, configuration, manifest string, started, now time.Time) bool {
	p := paused.Storage
	return !paused.Enabled && storageSHA256Pattern.MatchString(configuration) && storageSHA256Pattern.MatchString(manifest) &&
		p.ConfigurationSHA256 == configuration && p.ManifestSHA256 == manifest &&
		len(p.ConfigID) == 24 && strings.Trim(p.ConfigID, "0123456789abcdef") == "" && storageSHA256Pattern.MatchString(p.DocumentSHA256) &&
		p.Epoch.Seconds != 0 && p.ClusterTime.Seconds != 0 &&
		(p.ClusterTime.Seconds > p.Epoch.Seconds || p.ClusterTime.Seconds == p.Epoch.Seconds && p.ClusterTime.Increment >= p.Epoch.Increment) &&
		iamValidUTC(started) && iamValidUTC(now) && iamValidUTC(p.ObservedAt) && !p.ObservedAt.Before(started) && !p.ObservedAt.After(now)
}

// begin accepts the fence only after checking its complete request, original
// authorization and automation-history binding inside the journaled exchange.
func (s *maintenanceControllerSession) begin(until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	request, started, authorization := s.request, s.last, s.history.basis.boot.grant.SHA256()
	s.mu.Unlock()
	_, err := s.exchange("begin", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		var receipt hostoperation.MaintenanceIntent
		if ctx.Err() != nil || s.request.SHA256() != request.SHA256() || !canonicalGrowthRecord(result.Receipt, &receipt) ||
			!receipt.Matches(request, authorization, started, result.CompletedAt) || !receipt.Matches(request, authorization, started, s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.fenceAcknowledged = true
		return nil
	})
	return err
}

// refresh validates continuity before sending anything, then validates the host
// journal receipt before the exchange advances its retained request. The caller
// obtains signed from the live owner; detached bytes cannot renew ownership.
func (s *maintenanceControllerSession) refresh(signed []byte, until time.Time) error {
	if s == nil || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return s.refuseAt("request renewal > envelope")
	}
	signed = bytes.Clone(signed)
	s.mu.Lock()
	if !s.current() {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("request renewal > session not current")
	}
	previous, started := s.request, s.last
	var envelope hostoperation.MaintenanceEnvelope
	if !canonicalGrowthRecord(signed, &envelope) || envelope.Schema != "HostVMMaintenanceEnvelopeV1" ||
		len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(s.public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("request renewal > signature")
	}
	next, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started)
	if err != nil || !previous.CanRefresh(next, started) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("request renewal > not a continuation")
	}
	s.mu.Unlock()
	// receiptCheck names the receipt check that refused (fixed text); it is
	// read only after the exchange returns.
	receiptCheck := ""
	_, err = s.exchange("refresh", signed, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		// The protocol marshals the exact host journal bytes as a JSON byte string.
		var raw []byte
		var receipt hostoperation.MaintenanceRefreshRecord
		switch {
		case ctx.Err() != nil:
			receiptCheck = "context ended"
		case s.request.SHA256() != previous.SHA256():
			receiptCheck = "request changed"
		case !canonicalGrowthRecord(result.Receipt, &raw) || !canonicalGrowthRecord(raw, &receipt):
			receiptCheck = "receipt form"
		case !receipt.Matches(previous, next, started, result.CompletedAt):
			receiptCheck = "receipt at host completion"
		case !receipt.Matches(previous, next, started, s.clock().UTC()):
			receiptCheck = "receipt now"
		default:
			return nil
		}
		return errVMMaintenanceSession
	})
	if err != nil {
		if receiptCheck != "" {
			return s.refuseAt("request renewal > host refresh > " + receiptCheck)
		}
		return s.refuseAt("request renewal > host refresh > exchange")
	}
	return nil
}

// A refused concrete command cannot be recovered by calling a lower-level
// exchange on the same retained session.
func (s *maintenanceControllerSession) refuseReceiptCommand() error {
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
	}
	return errVMMaintenanceSession
}

// refuseAt names the refusing step (the first one wins) and consumes the
// session like refuseReceiptCommand.
func (s *maintenanceControllerSession) refuseAt(stage string, cause ...error) error {
	if s != nil {
		s.mu.Lock()
		if s.refusal == "" {
			s.refusal = stage
			for _, c := range cause {
				s.refusal = refusalStage(stage, c)
			}
		}
		s.mu.Unlock()
	}
	return s.refuseReceiptCommand()
}

// refusalName is the recorded refusal, or "".
func (s *maintenanceControllerSession) refusalName() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refusal
}
