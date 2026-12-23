// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// This is paused recovery metadata and database health, not proof of stored
// backup bytes, controller reachability or permission to restore PITR.
type maintenanceResumeHealth struct {
	Schema         string                            `json:"schema"`
	OperationID    string                            `json:"operationId"`
	BootID         string                            `json:"bootId"`
	RequestSHA256  string                            `json:"requestSHA256"`
	StopSealSHA256 string                            `json:"stopSealSHA256"`
	Health         DatabaseHealthObservation         `json:"health"`
	Paused         hostmongo.PBMPITRDrainObservation `json:"paused"`
	RecoveryInput  PITRVerificationInput             `json:"recoveryInput"`
	RecordedAt     time.Time                         `json:"recordedAt"`
}

// Ordinary enrolled health cannot open across the maintenance fence. This
// private constructor uses the concrete retained resume custody, after original
// service recovery, to load only the original signed CA and PBM credential.
func (s *maintenanceResumeSession) openResumeDatabase(ctx context.Context) (*enrolledDatabase, error) {
	if s == nil || s.checkResumedServices(ctx) != nil || s.database != nil {
		return nil, ErrMaintenanceRequest
	}
	proof := s.native.proof
	config := proof.Configuration()
	desired, err := enrolledHealthStorage(proof, s.enrollment)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	d := &enrolledDatabase{root: s.root, proof: proof, records: s.enrollment, activation: s.activation, desired: desired,
		id: hostmongo.Identity{ReplicaSet: config.ReplicaSet, MemberDNS: config.MemberDNS}, pitrEnabled: true}
	var agent []byte
	defer func() { clear(agent) }()
	good := false
	defer func() {
		if !good {
			d.close()
		}
	}()
	for _, file := range config.Files {
		switch file.Path {
		case "tls/pbm/ca.pem":
			d.ca, err = readBootMaterial(s.root, file)
		case "secrets/pbm-agent.yaml":
			agent, err = readBootMaterial(s.root, file)
		default:
			continue
		}
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
	}
	d.password, err = host.PBMCredentialFromAgentConfig(agent, config.ReplicaSet)
	if err != nil || len(d.ca) == 0 || d.recheck(ctx) != nil || s.checkResumedServices(ctx) != nil {
		return nil, ErrMaintenanceRequest
	}
	good = true
	return d, nil
}

func (s *maintenanceResumeSession) checkResumedServices(ctx context.Context) error {
	if s == nil || s.revalidate(ctx) != nil || !s.servicesAttempted || s.engineRunning == nil ||
		s.engineRunning.Revalidate(ctx) != nil || s.journal == nil || len(s.journal.records) < 8 ||
		s.serviceReceipts[0].Schema != "HostServiceResumedV1" || s.serviceReceipts[1].Schema != "HostServiceResumedV1" ||
		s.reobserveServices(ctx) != nil ||
		s.revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

func samePausedRecovery(original maintenanceDrainRecord, observed hostmongo.PBMPITRDrainObservation, replica string, now time.Time) bool {
	prior, current := original.Observation.Paused.Storage, observed.Paused.Storage
	if original.Observation.Paused.Enabled || observed.Paused.Enabled ||
		!databaseHealthFresh(observed.ObservedAt, now) || !databaseHealthFresh(current.ObservedAt, now) ||
		current.ObservedAt.Before(observed.Window.ObservedAt) || observed.ObservedAt.Before(current.ObservedAt) ||
		!timestampAtLeast(current.ClusterTime, prior.ClusterTime) ||
		!timestampAtLeast(current.ClusterTime, observed.Window.ClusterTime) ||
		!observed.Window.MatchesBackup(original.Completed, replica, now) {
		return false
	}
	current.ClusterTime, current.ObservedAt = prior.ClusterTime, prior.ObservedAt
	if current != prior {
		return false
	}
	window, old := observed.Window, original.Observation.Window
	window.Backup.ObservedAt = old.Backup.ObservedAt
	window.ClusterTime, window.ObservedAt = old.ClusterTime, old.ObservedAt
	return window == old
}

const resumedDatabaseInterval = 3 * time.Second

// awaitResumedDatabase repeats one complete read-only pass until it reports
// ready. Each pass is judged alone. A refusal or the stage deadline ends it.
func awaitResumedDatabase(ctx context.Context, interval time.Duration, observe func(context.Context) (bool, error)) error {
	for {
		if ctx.Err() != nil {
			return ErrMaintenanceRequest
		}
		ready, err := observe(ctx)
		if err != nil || ctx.Err() != nil {
			return ErrMaintenanceRequest
		}
		if ready {
			return nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrMaintenanceRequest
		case <-timer.C:
		}
	}
}

func (s *maintenanceResumeSession) observeResumeHealth(ctx context.Context) (maintenanceResumeHealth, error) {
	fail := func() (maintenanceResumeHealth, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceResumeHealth{}, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	if s.healthAttempted || len(s.journal.records) != 8 {
		s.mu.Unlock()
		return fail()
	}
	s.healthAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	d, err := s.openResumeDatabase(ctx)
	if err != nil {
		return fail()
	}
	s.database = d
	var original maintenanceDrainRecord
	if s.history.stopped.drainFile == nil || !decodeAutomationRecord(s.history.stopped.drainFile.data, &original) {
		return fail()
	}
	// The health record is bracketed by two new host inspections; the checks
	// between them may reuse the first (bootHostCustody.recheck). MongoDB needs
	// some seconds to become primary after its start, and PBM's agent more to
	// report again, so a pass that finds either not ready is repeated in full.
	var before BootHostObservation
	var first hostmongo.PBMPITRDrainObservation
	var health DatabaseHealthObservation
	var primaryAt, agentAt time.Time
	if awaitResumedDatabase(ctx, resumedDatabaseInterval, func(ctx context.Context) (bool, error) {
		if s.native.revalidate(ctx) != nil {
			return false, ErrMaintenanceRequest
		}
		s.native.mu.Lock()
		before = s.native.observation
		s.native.mu.Unlock()
		// Bracket the primary/agent reads with the exact original paused
		// document, empty PBM worker locks and unchanged finalized recovery index.
		first, err = hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, original.Observation.Paused, original.Backup)
		if err != nil || !samePausedRecovery(original, first, d.id.ReplicaSet, walltime.Now()) {
			return false, ErrMaintenanceRequest
		}
		health, err = readDatabaseHealth(ctx, d.id, d.ca, d.password,
			func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret) (hostmongo.PrimarySnapshot, error) {
				value, err := hostmongo.ObservePrimary(ctx, id, ca, password)
				primaryAt = value.ObservedAt
				return value, err
			},
			func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret) (hostmongo.Snapshot, error) {
				value, err := hostmongo.ObservePBM(ctx, id, ca, password)
				agentAt = value.ObservedAt
				return value, err
			})
		if err != nil {
			return false, ErrMaintenanceRequest
		}
		return health.PrimaryAvailable && health.PBMAgentAvailable && health.PBMStorageReachable, nil
	}) != nil {
		return fail()
	}
	last, err := hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, first.Paused, original.Backup)
	if err != nil || !samePausedRecovery(original, last, d.id.ReplicaSet, walltime.Now()) ||
		last.ObservedAt.Before(health.ObservedAt) || health.ObservedAt.Before(first.ObservedAt) {
		return fail()
	}
	bridge, err := hostmongo.ObservePBMPITRBridge(ctx, d.id, d.ca, d.password, d.desired, original.Backup)
	input := PITRVerificationInput{original.Completed, bridge, last.Window}
	var priorBridge maintenanceBridgeRecord
	if err != nil || s.history.stopped.bridgeFile == nil ||
		!decodeAutomationRecord(s.history.stopped.bridgeFile.data, &priorBridge) ||
		!sameResumeBridge(priorBridge.Input.Bridge, bridge) ||
		!s.history.stopped.validBridgeInput(input, original, walltime.Now()) ||
		d.recheck(ctx) != nil || s.checkResumedServices(ctx) != nil {
		return fail()
	}
	if s.native.revalidate(ctx) != nil {
		return fail()
	}
	s.native.mu.Lock()
	after := s.native.observation
	s.native.mu.Unlock()
	now := walltime.Now()
	if !databaseHealthFresh(first.ObservedAt, now) || !databaseHealthFresh(primaryAt, now) || !databaseHealthFresh(agentAt, now) ||
		!databaseHealthFresh(health.ObservedAt, now) ||
		!samePausedRecovery(original, last, d.id.ReplicaSet, now) {
		return fail()
	}
	// Configured here means the exact acknowledged maintenance projection,
	// including disabled PITR, rather than the ordinary enabled configuration.
	health.PBMStorageConfigured = true
	health, err = bindDatabaseHealth(before, after, health, now)
	if err != nil {
		return fail()
	}
	result := maintenanceResumeHealth{"HostMaintenanceResumeHealthV1", s.request.review.OperationID, s.bootID,
		s.request.SHA256(), maintenanceDigest(s.history.stopped.stopSealFile.data), health, last, input, now}
	if s.journal.append(ctx, "health", result, now) != nil || s.revalidate(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	s.health = &result
	return result, nil
}

func sameResumeBridge(previous, current hostmongo.PITRBridge) bool {
	current.Backup.ObservedAt = previous.Backup.ObservedAt
	current.ObservedAt = previous.ObservedAt
	return current == previous
}
