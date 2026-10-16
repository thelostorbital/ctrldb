// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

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
		return nil
	})
	return err
}

// refresh validates continuity before sending anything, then validates the host
// journal receipt before the exchange advances its retained request. The caller
// obtains signed from the live owner; detached bytes cannot renew ownership.
func (s *maintenanceControllerSession) refresh(signed []byte, until time.Time) error {
	if s == nil || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return s.refuseReceiptCommand()
	}
	signed = bytes.Clone(signed)
	s.mu.Lock()
	if !s.current() {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	previous, started := s.request, s.last
	var envelope hostoperation.MaintenanceEnvelope
	if !canonicalGrowthRecord(signed, &envelope) || envelope.Schema != "HostVMMaintenanceEnvelopeV1" ||
		len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(s.key.Public().(ed25519.PublicKey), hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	next, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started)
	if err != nil || !previous.CanRefresh(next, started) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	s.mu.Unlock()
	_, err = s.exchange("refresh", signed, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		// The protocol marshals the exact host journal bytes as a JSON byte string.
		var raw []byte
		var receipt hostoperation.MaintenanceRefreshRecord
		if ctx.Err() != nil || s.request.SHA256() != previous.SHA256() || !canonicalGrowthRecord(result.Receipt, &raw) ||
			!canonicalGrowthRecord(raw, &receipt) || !receipt.Matches(previous, next, started, result.CompletedAt) ||
			!receipt.Matches(previous, next, started, s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		return nil
	})
	return err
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
