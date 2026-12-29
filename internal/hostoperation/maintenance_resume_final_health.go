// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Indexed coverage is not stored-byte proof. The controller must independently
// verify recovery before completing the operation and releasing ownership.
type maintenanceRecoveredHealth struct {
	Schema            string                       `json:"schema"`
	OperationID       string                       `json:"operationId"`
	BootID            string                       `json:"bootId"`
	RequestSHA256     string                       `json:"requestSHA256"`
	PITROutcomeSHA256 string                       `json:"pitrOutcomeSHA256"`
	Health            DatabaseHealthObservation    `json:"health"`
	Storage           hostmongo.PBMStorageSnapshot `json:"storage"`
	Window            hostmongo.PITRWindow         `json:"window"`
	Bridge            hostmongo.PITRBridge         `json:"bridge"`
	RecordedAt        time.Time                    `json:"recordedAt"`
}

func matchesResumedStorage(previous, current hostmongo.PBMStorageSnapshot, now time.Time) bool {
	if !databaseHealthFresh(current.ObservedAt, now) || current.ObservedAt.Before(previous.ObservedAt) ||
		!timestampAtLeast(current.ClusterTime, previous.ClusterTime) {
		return false
	}
	current.ObservedAt, current.ClusterTime = previous.ObservedAt, previous.ClusterTime
	return current == previous
}

// A valid but not-yet-advanced window is pending. Drift, gaps or malformed
// metadata are errors. Neither pending nor error can produce completion proof.
func recoveredWindowState(original PITRVerificationInput, epoch hostmongo.Timestamp, current hostmongo.PITRWindow, replica string, now time.Time) (pending bool, err error) {
	if epoch.Seconds == 0 || !current.MatchesBackup(original.Completed, replica, now) ||
		!timestampAtLeast(current.ClusterTime, epoch) ||
		current.Chunks < original.Window.Chunks || current.Bytes < original.Window.Bytes ||
		!timestampAtLeast(current.End, original.Window.End) {
		return false, ErrMaintenanceRequest
	}
	return !timestampAtLeast(current.End, epoch), nil
}

// Each call is one bounded read-only probe. Pending probes may be repeated by
// fresh signed commands, within live session/request custody. They do not
// extend any request, receipt, native capability or provider evidence deadline.
func (s *maintenanceResumeSession) observeRecoveredHealth(ctx context.Context) (maintenanceRecoveredHealth, bool, error) {
	fail := func() (maintenanceRecoveredHealth, bool, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceRecoveredHealth{}, false, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil || s.database == nil || s.health == nil ||
		s.pitrAuthority == nil || s.pitrAuthority.intent == nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	if s.recovered != nil || s.recoveredProbes >= vmmaintenance.MaxRecoveryProbes || len(s.journal.records) != 11 {
		s.mu.Unlock()
		return fail()
	}
	s.recoveredProbes++
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	result, pending, err := s.readRecoveredHealth(ctx)
	if err != nil {
		return fail()
	}
	if pending {
		return maintenanceRecoveredHealth{}, true, nil
	}
	if s.journal.append(ctx, "recovered-health", result, result.RecordedAt) != nil ||
		s.checkResumedServices(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	s.recovered = &result
	return result, false, nil
}

// A new observation, not a modification of any previous receipt. Both callers
// bound their own attempt count and retain the concrete session throughout.
func (s *maintenanceResumeSession) readRecoveredHealth(ctx context.Context) (maintenanceRecoveredHealth, bool, error) {
	fail := func() (maintenanceRecoveredHealth, bool, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceRecoveredHealth{}, false, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil || s.database == nil || s.health == nil ||
		s.pitrAuthority == nil || s.pitrAuthority.intent == nil || s.database.recheck(ctx) != nil ||
		s.journal == nil || len(s.journal.records) < 11 {
		return fail()
	}
	var wrapper maintenanceResumeRecord
	var outcome maintenanceResumePITROutcome
	if !decodeAutomationRecord(s.journal.records[10].data, &wrapper) ||
		!decodeAutomationRecord(wrapper.Payload, &outcome) ||
		outcome.Schema != "HostMaintenancePITRResumedV1" || outcome.IntentSHA256 != maintenanceDigest(s.journal.records[9].data) ||
		!validResumedPITR(*s.pitrAuthority.intent, outcome.State) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	d := s.database
	// The health record is bracketed by two new host inspections; the checks
	// between them may reuse the first (bootHostCustody.recheck).
	if s.native.revalidate(ctx) != nil {
		return fail()
	}
	s.native.mu.Lock()
	before := s.native.observation
	s.native.mu.Unlock()
	var primaryAt, agentAt time.Time
	var storage hostmongo.PBMStorageSnapshot
	health, err := readConfiguredDatabaseHealth(ctx, d.id, d.ca, d.password, d.desired,
		func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret) (hostmongo.PrimarySnapshot, error) {
			value, err := hostmongo.ObservePrimary(ctx, id, ca, password)
			primaryAt = value.ObservedAt
			return value, err
		},
		func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret) (hostmongo.Snapshot, error) {
			value, err := hostmongo.ObservePBM(ctx, id, ca, password)
			agentAt = value.ObservedAt
			return value, err
		},
		func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration) (hostmongo.PBMStorageSnapshot, error) {
			value, err := hostmongo.ObservePBMStorage(ctx, id, ca, password, desired)
			if err != nil || !matchesResumedStorage(outcome.State.Storage, value, walltime.Now()) {
				return hostmongo.PBMStorageSnapshot{}, ErrMaintenanceRequest
			}
			storage = value
			return value, nil
		}, walltime.Now)
	if err != nil || !health.PrimaryAvailable || !health.PBMAgentAvailable || !health.PBMStorageReachable || !health.PBMStorageConfigured {
		return fail()
	}
	original := s.health.RecoveryInput
	window, err := hostmongo.ObservePBMPITRWindow(ctx, d.id, d.ca, d.password, d.desired,
		hostmongo.BackupIdentity{Name: original.Completed.Name, OperationID: original.Completed.OperationID})
	if err != nil || window.ObservedAt.Before(health.ObservedAt) {
		return fail()
	}
	// The provider verifier needs a fresh bridge observation after this exact
	// window. Retain the original bridge identity; do not substitute a newer
	// bridge or rewrite its old observation timestamp.
	bridge, err := hostmongo.ObservePBMPITRBridge(ctx, d.id, d.ca, d.password, d.desired,
		hostmongo.BackupIdentity{Name: original.Completed.Name, OperationID: original.Completed.OperationID})
	if err != nil || !sameResumeBridge(original.Bridge, bridge) ||
		bridge.ObservedAt.Before(window.ObservedAt) || !bridge.MatchesBackup(original.Completed, d.id.ReplicaSet, walltime.Now()) {
		return fail()
	}
	// Reobserve configuration after indexed coverage; concurrent epoch changes
	// must not hide behind an earlier healthy configuration read.
	last, err := hostmongo.ObservePBMStorage(ctx, d.id, d.ca, d.password, d.desired)
	if err != nil || !matchesResumedStorage(storage, last, walltime.Now()) ||
		last.ObservedAt.Before(bridge.ObservedAt) || !timestampAtLeast(last.ClusterTime, window.ClusterTime) ||
		d.recheck(ctx) != nil || s.checkResumedServices(ctx) != nil || s.native.revalidate(ctx) != nil {
		return fail()
	}
	now := walltime.Now()
	pending, err := recoveredWindowState(original, outcome.State.Storage.Epoch, window, d.id.ReplicaSet, now)
	if err != nil || !databaseHealthFresh(primaryAt, now) || !databaseHealthFresh(agentAt, now) ||
		!databaseHealthFresh(health.ObservedAt, now) || !matchesResumedStorage(outcome.State.Storage, last, now) {
		return fail()
	}
	s.native.mu.Lock()
	after := s.native.observation
	s.native.mu.Unlock()
	health, err = bindDatabaseHealth(before, after, health, now)
	if err != nil {
		return fail()
	}
	if pending {
		return maintenanceRecoveredHealth{}, true, nil
	}
	result := maintenanceRecoveredHealth{"HostMaintenanceRecoveredHealthV1", s.request.review.OperationID, s.bootID,
		s.request.SHA256(), maintenanceDigest(s.journal.records[10].data), health, last, window, bridge, now}
	return result, false, nil
}
