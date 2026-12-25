// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceDrainName = "pitr-drain.observed.json"

type maintenanceDrainRecord struct {
	Schema             string                            `json:"schema"`
	OperationID        string                            `json:"operationId"`
	RequestSHA256      string                            `json:"requestSHA256"`
	PauseOutcomeSHA256 string                            `json:"pauseOutcomeSHA256"`
	Backup             hostmongo.BackupIdentity          `json:"backup"`
	Completed          hostmongo.BackupSnapshot          `json:"completed"`
	Observation        hostmongo.PBMPITRDrainObservation `json:"observation"`
	RecordedAt         time.Time                         `json:"recordedAt"`
}

// observePITRDrain records one read-only drain observation after the exact
// acknowledged pause. It does not verify object bytes or authorize a service
// or VM stop. A failed/ambiguous observation keeps the fence and prevents a
// second attempt in this session.
func (s *maintenanceSession) observePITRDrain(ctx context.Context) (hostmongo.PBMPITRDrainObservation, error) {
	fail := func() (hostmongo.PBMPITRDrainObservation, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return hostmongo.PBMPITRDrainObservation{}, ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || s.database == nil || s.backup.Name == "" || s.backup.OperationID == "" {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.drainFile != nil || s.pauseFiles[1] == nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var pause maintenancePauseOutcomeRecord
	if !decodeAutomationRecord(s.pauseFiles[1].data, &pause) {
		s.mu.Unlock()
		return fail()
	}
	s.mu.Unlock()
	if s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	d := s.database
	backup := hostmongo.BackupIdentity{Name: s.backup.Name, OperationID: s.backup.OperationID}
	observed, err := hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, pause.Paused, backup)
	if err != nil || !observed.Window.MatchesBackup(s.backup, d.id.ReplicaSet, walltime.Now()) || s.revalidate(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.drainFile != nil || s.pauseFiles[1] == nil || s.checkJournal() != nil {
		s.failed = true
		return hostmongo.PBMPITRDrainObservation{}, ErrMaintenanceRequest
	}
	record := maintenanceDrainRecord{"HostMaintenancePITRDrainV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(s.pauseFiles[1].data), backup, s.backup, observed, walltime.Now()}
	if !s.validDrainRecord(record, pause) {
		s.failed = true
		return hostmongo.PBMPITRDrainObservation{}, ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceDrainName, record)
	if err != nil {
		s.failed = true
		return hostmongo.PBMPITRDrainObservation{}, ErrMaintenanceRequest
	}
	s.drainFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return hostmongo.PBMPITRDrainObservation{}, ErrMaintenanceRequest
	}
	return observed, nil
}

func (s *maintenanceSession) checkDrainJournal(dir *os.Root) error {
	if s.drainFile == nil {
		return nil
	}
	if s.pauseFiles[1] == nil {
		return ErrMaintenanceRequest
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceDrainName, s.drainFile)
	if err != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceDrainRecord
	var pause maintenancePauseOutcomeRecord
	if !decodeAutomationRecord(raw, &record) || !decodeAutomationRecord(s.pauseFiles[1].data, &pause) || !s.validDrainRecord(record, pause) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validDrainRecord(record maintenanceDrainRecord, pause maintenancePauseOutcomeRecord) bool {
	if s == nil || s.pauseFiles[1] == nil {
		return false
	}
	window, observed := record.Observation.Window, record.Observation
	comparison := window.Backup
	comparison.ObservedAt = record.Completed.ObservedAt
	previous, current := pause.Paused.Storage, observed.Paused.Storage
	if record.Schema != "HostMaintenancePITRDrainV1" || record.OperationID != s.intent.OperationID || !s.journalHasRequest(record.RequestSHA256) || record.PauseOutcomeSHA256 != maintenanceDigest(s.pauseFiles[1].data) ||
		pause.Schema != "HostMaintenancePITRPauseOutcomeV1" || pause.OperationID != record.OperationID || observed.Paused.Enabled || pause.Paused.Enabled ||
		current.ConfigID != previous.ConfigID || current.DocumentSHA256 != previous.DocumentSHA256 || current.ConfigurationSHA256 != previous.ConfigurationSHA256 || current.ManifestSHA256 != previous.ManifestSHA256 || current.Epoch != previous.Epoch ||
		!timestampAtLeast(current.ClusterTime, previous.ClusterTime) || current.ObservedAt.Before(previous.ObservedAt) ||
		record.Backup.Name == "" || record.Backup.OperationID == "" || record.Completed.Name != record.Backup.Name || record.Completed.OperationID != record.Backup.OperationID ||
		record.Completed.ConfigurationSHA256 != previous.ConfigurationSHA256 || record.Completed.ObservedAt.IsZero() || record.Completed.ObservedAt.Location() != time.UTC || !window.ObservedAt.After(record.Completed.ObservedAt) || comparison != record.Completed ||
		window.Backup.Name != record.Backup.Name || window.Backup.OperationID != record.Backup.OperationID || window.Backup.ConfigurationSHA256 != previous.ConfigurationSHA256 ||
		!automationMetadataID.MatchString(window.Backup.MetadataID) || !hashPattern.MatchString(window.Backup.MetadataSHA256) || window.Backup.Size < 1 || window.Backup.CompletedAt.Location() != time.UTC || window.Backup.CompletedAt.After(window.ObservedAt) ||
		window.Backup.ObservedAt.Location() != time.UTC || window.Backup.ObservedAt.After(window.ObservedAt) || !timestampAtLeast(window.Backup.LastWrite, window.Backup.FirstWrite) ||
		window.ReplicaSet == "" || window.Chunks < 1 || window.Bytes < 1 || !hashPattern.MatchString(window.IndexSHA256) || !timestampAtLeast(window.End, current.Epoch) || !timestampAtLeast(window.ClusterTime, window.End) ||
		observed.ObservedAt.Location() != time.UTC || current.ObservedAt.Location() != time.UTC || window.ObservedAt.Location() != time.UTC ||
		window.ObservedAt.Before(pause.RecordedAt) || observed.ObservedAt.Before(window.ObservedAt) || observed.ObservedAt.Before(current.ObservedAt) ||
		record.RecordedAt.Location() != time.UTC || record.RecordedAt.Before(pause.RecordedAt) || record.RecordedAt.Before(observed.ObservedAt) || record.RecordedAt.After(walltime.Now()) {
		return false
	}
	if s.database != nil && window.ReplicaSet != s.database.id.ReplicaSet {
		return false
	}
	if s.backup.Name != "" && record.Completed != s.backup {
		return false
	}
	return true
}
