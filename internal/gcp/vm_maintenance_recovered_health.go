// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func validMaintenanceRecoveredHealth(r hostoperation.MaintenanceRecoveredHealth, prior hostoperation.MaintenanceResumeHealth,
	resumed hostmongo.PBMPITRMaintenanceState, request string, started, now time.Time) bool {
	atLeast := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment >= b.Increment
	}
	h, old, w := r.Health, prior.RecoveryInput, r.Window
	if !iamValidUTC(started) || !iamValidUTC(now) || now.Before(started) ||
		r.Schema != "HostMaintenanceRecoveredHealthV1" || r.OperationID != prior.OperationID || r.BootID != prior.BootID ||
		!maintenanceNonzeroHash(request) || r.RequestSHA256 != request || !maintenanceNonzeroHash(r.PITROutcomeSHA256) ||
		h.Schema != "HostDatabaseHealthV1" || h.AuthorizationSHA256 != prior.Health.AuthorizationSHA256 ||
		!maintenanceNonzeroHash(h.AuthorizationSHA256) || !h.PrimaryAvailable || !h.PBMAgentAvailable ||
		!h.PBMStorageReachable || !h.PBMStorageConfigured ||
		!maintenanceTimeBetween(h.ObservedAt, started, r.RecordedAt) || h.ObservedAt.Before(resumed.Storage.ObservedAt) ||
		now.Sub(h.ObservedAt) > 30*time.Second || !maintenanceTimeBetween(r.RecordedAt, h.ObservedAt, now) ||
		!iamValidUTC(h.EffectiveTLSExpiresAt) || h.EffectiveTLSExpiresAt != prior.Health.EffectiveTLSExpiresAt ||
		!now.Before(h.EffectiveTLSExpiresAt) || !resumed.Enabled ||
		!maintenanceTimeBetween(r.Storage.ObservedAt, r.Bridge.ObservedAt, r.RecordedAt) ||
		!maintenanceTimeBetween(r.Bridge.ObservedAt, w.ObservedAt, r.RecordedAt) ||
		w.ObservedAt.Before(h.ObservedAt) ||
		!w.MatchesBackup(old.Completed, old.Window.ReplicaSet, now) ||
		!r.Bridge.MatchesBackup(old.Completed, old.Window.ReplicaSet, now) ||
		!atLeast(w.End, resumed.Storage.Epoch) || !atLeast(w.End, old.Window.End) ||
		!atLeast(w.ClusterTime, resumed.Storage.Epoch) || !atLeast(w.ClusterTime, old.Window.ClusterTime) ||
		w.Chunks < old.Window.Chunks || w.Bytes < old.Window.Bytes ||
		!atLeast(r.Storage.ClusterTime, w.ClusterTime) || !atLeast(r.Storage.ClusterTime, resumed.Storage.ClusterTime) {
		return false
	}
	storage := r.Storage
	storage.ClusterTime, storage.ObservedAt = resumed.Storage.ClusterTime, resumed.Storage.ObservedAt
	bridge := r.Bridge
	bridge.Backup.ObservedAt, bridge.ObservedAt = old.Bridge.Backup.ObservedAt, old.Bridge.ObservedAt
	return storage == resumed.Storage && bridge == old.Bridge
}

// One authenticated bounded probe. Pending never supplies completion evidence;
// only a new command may probe again, with the original deadlines unchanged.
func (s *maintenanceResumeController) observeRecoveredHealth(until time.Time) (bool, error) {
	if s == nil {
		return false, errVMMaintenanceSession
	}
	s.mu.Lock()
	if !s.current() || s.pitr == nil || s.health == nil || s.recovered != nil || s.recoveredProbes >= vmmaintenance.MaxRecoveryProbes {
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
		s.mu.Unlock()
		return false, errVMMaintenanceSession
	}
	s.recoveredProbes++
	s.mu.Unlock()
	pending := false
	_, err := s.exchange("resume-recovered-health", nil, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		var probe hostoperation.MaintenanceResumeHealthProbe
		if s.recovered != nil || !canonicalGrowthRecord(result.Receipt, &probe) ||
			(probe.Pending && probe.Health != nil) || (!probe.Pending && probe.Health == nil) {
			return errVMMaintenanceSession
		}
		if probe.Pending {
			pending = true
			return nil
		}
		if !validMaintenanceRecoveredHealth(*probe.Health, *s.health, *s.pitr, s.request.SHA256(), s.commandStarted, result.CompletedAt) ||
			!validMaintenanceRecoveredHealth(*probe.Health, *s.health, *s.pitr, s.request.SHA256(), s.commandStarted, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.recovered = probe.Health
		return nil
	})
	if err != nil {
		return false, err
	}
	return pending, nil
}
