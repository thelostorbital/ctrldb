// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumePITRIntent struct {
	Schema   string                             `json:"schema"`
	Recovery maintenanceResumeRecovery          `json:"recovery"`
	Intent   hostmongo.PBMPITRMaintenanceIntent `json:"intent"`
}

type maintenanceResumePITROutcome struct {
	Schema       string                            `json:"schema"`
	IntentSHA256 string                            `json:"intentSHA256"`
	State        hostmongo.PBMPITRMaintenanceState `json:"state"`
}

type maintenanceResumePITRAuthority struct {
	mu                               sync.Mutex
	session                          *maintenanceResumeSession
	recovery                         maintenanceResumeRecovery
	previous                         hostmongo.PBMPITRMaintenanceState
	healthStartedAt                  time.Time
	intent                           *hostmongo.PBMPITRMaintenanceIntent
	beforeAttempted, recordAttempted bool
}

// Only the eventual authenticated fixed resume command may supply recovery.
// This private stage performs one conditional update; no retry or compensation
// follows an ambiguous acknowledgement. It does not close either journal.
func (s *maintenanceResumeSession) resumePITR(ctx context.Context, recovery maintenanceResumeRecovery) (hostmongo.PBMPITRMaintenanceState, error) {
	fail := func() (hostmongo.PBMPITRMaintenanceState, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return hostmongo.PBMPITRMaintenanceState{}, ErrMaintenanceRequest
	}
	if s == nil || s.checkResumedServices(ctx) != nil || s.database == nil ||
		!s.validResumeRecovery(recovery, walltime.Now()) || s.database.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	if s.pitrAttempted || len(s.journal.records) != 9 {
		s.mu.Unlock()
		return fail()
	}
	s.pitrAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	d := s.database
	var original maintenanceDrainRecord
	if s.history.stopped.drainFile == nil || !decodeAutomationRecord(s.history.stopped.drainFile.data, &original) {
		return fail()
	}
	// Provider verification may take time. Reobserve primary, agent and the
	// unchanged paused configuration/index rather than extending old health.
	probeStartedAt := walltime.Now()
	health, err := readDatabaseHealth(ctx, d.id, d.ca, d.password, hostmongo.ObservePrimary, hostmongo.ObservePBM)
	if err != nil || !health.PrimaryAvailable || !health.PBMAgentAvailable || !health.PBMStorageReachable {
		return fail()
	}
	paused, err := hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, original.Observation.Paused, original.Backup)
	if err != nil || !samePausedRecovery(original, paused, d.id.ReplicaSet, walltime.Now()) ||
		!databaseHealthFresh(health.ObservedAt, walltime.Now()) || s.checkResumedServices(ctx) != nil ||
		!s.validResumeRecovery(recovery, walltime.Now()) || d.recheck(ctx) != nil {
		return fail()
	}
	a := &maintenanceResumePITRAuthority{session: s, recovery: recovery, previous: paused.Paused, healthStartedAt: probeStartedAt}
	s.pitrAuthority = a
	result, err := hostmongo.SetPBMPITRForMaintenance(ctx, d.id, d.ca, d.password, d.desired, paused.Paused, true, a)
	if err != nil || a.intent == nil || !validResumedPITR(*a.intent, result) || len(s.journal.records) != 11 ||
		s.checkResumedServices(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	return result, nil
}

func (a *maintenanceResumePITRAuthority) check(ctx context.Context) error {
	if a == nil || a.session == nil || a.session.pitrAuthority != a || !a.session.pitrAttempted ||
		a.session.database == nil || a.session.checkResumedServices(ctx) != nil ||
		a.session.database.recheck(ctx) != nil || !a.session.validResumeRecovery(a.recovery, walltime.Now()) ||
		!databaseHealthFresh(a.healthStartedAt, walltime.Now()) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenanceResumePITRAuthority) BeforePBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.beforeAttempted {
		return ErrMaintenanceRequest
	}
	a.beforeAttempted = true
	if a.check(ctx) != nil || !intent.Enabled || intent.Previous.Enabled ||
		!sameFreshMaintenanceConfiguration(a.previous, intent.Previous, walltime.Now()) ||
		intent.Epoch != intent.Previous.Storage.ClusterTime || !timestampAtLeast(intent.Epoch, intent.Previous.Storage.Epoch) ||
		intent.Epoch == intent.Previous.Storage.Epoch || !hashPattern.MatchString(intent.DocumentSHA256) ||
		intent.DocumentSHA256 == intent.Previous.Storage.DocumentSHA256 ||
		len(a.session.journal.records) != 9 {
		return ErrMaintenanceRequest
	}
	record := maintenanceResumePITRIntent{"HostMaintenancePITRResumeIntentV1", a.recovery, intent}
	if a.session.journal.append(ctx, "pitr-intent", record, walltime.Now()) != nil {
		return ErrMaintenanceRequest
	}
	copy := intent
	a.intent = &copy
	return nil
}

func (a *maintenanceResumePITRAuthority) RevalidatePBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intent == nil || *a.intent != intent || a.check(ctx) != nil {
		return ErrMaintenanceRequest
	}
	var wrapper maintenanceResumeRecord
	var record maintenanceResumePITRIntent
	j := a.session.journal
	if len(j.records) < 10 || !decodeAutomationRecord(j.records[9].data, &wrapper) ||
		!decodeAutomationRecord(wrapper.Payload, &record) || record.Intent != intent || record.Recovery != a.recovery {
		return ErrMaintenanceRequest
	}
	return nil
}

func validResumedPITR(intent hostmongo.PBMPITRMaintenanceIntent, result hostmongo.PBMPITRMaintenanceState) bool {
	before, after := intent.Previous.Storage, result.Storage
	return intent.Enabled && !intent.Previous.Enabled && result.Enabled &&
		intent.Epoch == before.ClusterTime && timestampAtLeast(intent.Epoch, before.Epoch) && intent.Epoch != before.Epoch &&
		hashPattern.MatchString(intent.DocumentSHA256) && intent.DocumentSHA256 != before.DocumentSHA256 &&
		after.ConfigID == before.ConfigID && after.ConfigurationSHA256 == before.ConfigurationSHA256 &&
		after.ManifestSHA256 == before.ManifestSHA256 && after.DocumentSHA256 == intent.DocumentSHA256 &&
		after.Epoch == intent.Epoch && timestampAtLeast(after.ClusterTime, before.ClusterTime) &&
		maintenanceEngineTime(after.ObservedAt) && !after.ObservedAt.Before(before.ObservedAt)
}

func (a *maintenanceResumePITRAuthority) RecordPBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent, result hostmongo.PBMPITRMaintenanceState) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recordAttempted {
		return ErrMaintenanceRequest
	}
	a.recordAttempted = true
	if a.intent == nil || *a.intent != intent || !validResumedPITR(intent, result) ||
		a.check(ctx) != nil || len(a.session.journal.records) != 10 {
		return ErrMaintenanceRequest
	}
	j := a.session.journal
	return j.append(ctx, "pitr-completed", maintenanceResumePITROutcome{"HostMaintenancePITRResumedV1", maintenanceDigest(j.records[9].data), result}, walltime.Now())
}

var _ hostmongo.PBMPITRMaintenanceAuthority = (*maintenanceResumePITRAuthority)(nil)
