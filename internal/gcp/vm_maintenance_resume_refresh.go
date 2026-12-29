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

// Refresh is allowed between probes, never between a provider proof and the
// command consuming that proof. Every acknowledged refresh is bound in the
// terminal host seal, and cannot extend an expired predecessor.
func (s *maintenanceResumeController) refresh(signed []byte, until time.Time) error {
	if s == nil || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return s.refuse()
	}
	signed = bytes.Clone(signed)
	s.mu.Lock()
	if !s.current() || s.begun == nil || len(s.refreshDigests) >= 64 || s.completed != nil ||
		s.completionRecovery != nil || (s.recovery != nil && s.pitr == nil) {
		s.mu.Unlock()
		return s.refuse()
	}
	previous := s.request
	var envelope hostoperation.MaintenanceEnvelope
	if !canonicalGrowthRecord(signed, &envelope) || envelope.Schema != "HostVMMaintenanceEnvelopeV1" ||
		!ed25519.Verify(s.parent.public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		s.mu.Unlock()
		return s.refuse()
	}
	next, err := hostoperation.ParseMaintenanceRequest(envelope.Request, s.last)
	if err != nil || !previous.CanRefresh(next, s.last) {
		s.mu.Unlock()
		return s.refuse()
	}
	s.mu.Unlock()
	_, err = s.exchange("refresh", signed, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		hash, ok := maintenanceJournalAcknowledgement(result.Receipt)
		if !ok || s.request.SHA256() != previous.SHA256() ||
			!previous.CanRefresh(next, result.CompletedAt) || !previous.CanRefresh(next, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.refreshDigests = append(s.refreshDigests, hash)
		return nil
	})
	return err
}
