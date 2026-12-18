// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// The prior observations were validated while preparing the same restart.
// Their timestamps remain historical; only new observations must be fresh.
func validMaintenanceResumeHealth(r hostoperation.MaintenanceResumeHealth, begun hostoperation.MaintenanceResumeBegun,
	request string, drained hostmongo.PBMPITRDrainObservation, bridged hostoperation.PITRVerificationInput,
	replica string, started, now time.Time) bool {
	h, p, input := r.Health, r.Paused, r.RecoveryInput
	if r.Schema != "HostMaintenanceResumeHealthV1" || r.OperationID != begun.OperationID || r.BootID != begun.BootID ||
		!maintenanceNonzeroHash(request) || r.RequestSHA256 != request || r.StopSealSHA256 != begun.StopSealSHA256 ||
		!maintenanceNonzeroHash(begun.StopSealSHA256) ||
		!maintenanceTimeBetween(r.RecordedAt, started, now) ||
		h.Schema != "HostDatabaseHealthV1" || h.AuthorizationSHA256 != begun.AuthorizationSHA256 ||
		!maintenanceNonzeroHash(begun.AuthorizationSHA256) || !h.PrimaryAvailable || !h.PBMAgentAvailable ||
		!h.PBMStorageReachable || !h.PBMStorageConfigured ||
		!maintenanceTimeBetween(h.ObservedAt, started, r.RecordedAt) || now.Sub(h.ObservedAt) > 30*time.Second ||
		!iamValidUTC(h.EffectiveTLSExpiresAt) || !now.Before(h.EffectiveTLSExpiresAt) ||
		!validMaintenanceDrainReceipt(p, drained.Paused, replica, started, now) ||
		p.Window.ObservedAt.Before(h.ObservedAt) || p.ObservedAt.After(input.Bridge.ObservedAt) ||
		input.Bridge.ObservedAt.After(r.RecordedAt) || input.Window != p.Window || input.Completed != bridged.Completed ||
		!validMaintenanceBridgeReceipt(input, drained, replica, started, now) {
		return false
	}
	// A fresh cluster clock is allowed, but the paused document, complete
	// recovery index and bridge object must remain exactly the retained ones.
	storage, priorStorage := p.Paused.Storage, drained.Paused.Storage
	storage.ClusterTime, storage.ObservedAt = priorStorage.ClusterTime, priorStorage.ObservedAt
	window, priorWindow := p.Window, drained.Window
	window.Backup.ObservedAt = priorWindow.Backup.ObservedAt
	window.ClusterTime, window.ObservedAt = priorWindow.ClusterTime, priorWindow.ObservedAt
	bridge, priorBridge := input.Bridge, bridged.Bridge
	bridge.Backup.ObservedAt, bridge.ObservedAt = priorBridge.Backup.ObservedAt, priorBridge.ObservedAt
	return storage == priorStorage && window == priorWindow && bridge == priorBridge
}

func (s *maintenanceResumeController) observeHealth(until time.Time) (hostoperation.MaintenanceResumeHealth, error) {
	var receipt hostoperation.MaintenanceResumeHealth
	if s == nil {
		return receipt, errVMMaintenanceSession
	}
	_, err := s.exchange("resume-health", nil, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		p := s.parent
		if s.begun == nil || s.services == nil || s.health != nil || p.drained == nil || p.bridged == nil ||
			!canonicalGrowthRecord(result.Receipt, &receipt) {
			return errVMMaintenanceSession
		}
		replica := p.history.basis.boot.grant.Configuration().ReplicaSet
		if !validMaintenanceResumeHealth(receipt, *s.begun, s.request.SHA256(), *p.drained, *p.bridged, replica, s.commandStarted, result.CompletedAt) ||
			!validMaintenanceResumeHealth(receipt, *s.begun, s.request.SHA256(), *p.drained, *p.bridged, replica, s.commandStarted, p.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.health = &receipt
		return nil
	})
	if err != nil {
		return hostoperation.MaintenanceResumeHealth{}, err
	}
	return receipt, nil
}
