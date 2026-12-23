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

const maintenanceBridgeName = "pitr-bridge.observed.json"

type maintenanceBridgeRecord struct {
	Schema        string                `json:"schema"`
	OperationID   string                `json:"operationId"`
	RequestSHA256 string                `json:"requestSHA256"`
	DrainSHA256   string                `json:"drainSHA256"`
	Input         PITRVerificationInput `json:"input"`
	InputSHA256   string                `json:"inputSHA256"`
	RecordedAt    time.Time             `json:"recordedAt"`
}

// observePITRBridge makes one fresh read-only verification input after the
// drained index. It accepts neither a caller-selected backup nor a changed
// paused index. A controller must independently verify the exact cloud object
// bytes before this input can contribute to any shutdown decision.
func (s *maintenanceSession) observePITRBridge(ctx context.Context) (PITRVerificationInput, error) {
	fail := func() (PITRVerificationInput, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return PITRVerificationInput{}, ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || s.database == nil || s.backup.Name == "" || s.backup.OperationID == "" {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.bridgeFile != nil || s.drainFile == nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var drain maintenanceDrainRecord
	if !decodeAutomationRecord(s.drainFile.data, &drain) {
		s.mu.Unlock()
		return fail()
	}
	drainSHA := maintenanceDigest(s.drainFile.data)
	s.mu.Unlock()
	if s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	d := s.database
	backup := hostmongo.BackupIdentity{Name: s.backup.Name, OperationID: s.backup.OperationID}
	window, err := hostmongo.ObservePBMPITRWindow(ctx, d.id, d.ca, d.password, d.desired, backup)
	if err != nil {
		return fail()
	}
	bridge, err := hostmongo.ObservePBMPITRBridge(ctx, d.id, d.ca, d.password, d.desired, backup)
	now := walltime.Now()
	input := PITRVerificationInput{s.backup, bridge, window}
	if err != nil || !s.validBridgeInput(input, drain, now) || s.revalidate(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.bridgeFile != nil || s.drainFile == nil || s.checkJournal() != nil || maintenanceDigest(s.drainFile.data) != drainSHA {
		s.failed = true
		return PITRVerificationInput{}, ErrMaintenanceRequest
	}
	record := maintenanceBridgeRecord{"HostMaintenancePITRBridgeV1", s.intent.OperationID, s.request.SHA256(), drainSHA, input, input.SHA256(), walltime.Now()}
	if !s.validBridgeRecord(record, drain) {
		s.failed = true
		return PITRVerificationInput{}, ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceBridgeName, record)
	if err != nil {
		s.failed = true
		return PITRVerificationInput{}, ErrMaintenanceRequest
	}
	s.bridgeFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return PITRVerificationInput{}, ErrMaintenanceRequest
	}
	return input, nil
}

func (s *maintenanceSession) checkBridgeJournal(dir *os.Root) error {
	if s.bridgeFile == nil {
		return nil
	}
	if s.drainFile == nil {
		return ErrMaintenanceRequest
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceBridgeName, s.bridgeFile)
	if err != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceBridgeRecord
	var drain maintenanceDrainRecord
	if !decodeAutomationRecord(raw, &record) || !decodeAutomationRecord(s.drainFile.data, &drain) || !s.validBridgeRecord(record, drain) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validBridgeRecord(record maintenanceBridgeRecord, drain maintenanceDrainRecord) bool {
	if s == nil || s.drainFile == nil || record.Schema != "HostMaintenancePITRBridgeV1" || record.OperationID != s.intent.OperationID || !s.journalHasRequest(record.RequestSHA256) ||
		record.DrainSHA256 != maintenanceDigest(s.drainFile.data) || record.InputSHA256 != record.Input.SHA256() || !hashPattern.MatchString(record.InputSHA256) ||
		record.RecordedAt.Location() != time.UTC || record.RecordedAt.Before(drain.RecordedAt) || record.RecordedAt.After(walltime.Now()) {
		return false
	}
	return s.validBridgeInput(record.Input, drain, record.RecordedAt)
}

func (s *maintenanceSession) validBridgeInput(input PITRVerificationInput, drain maintenanceDrainRecord, now time.Time) bool {
	if s == nil || now.IsZero() || now.Location() != time.UTC || drain.Completed != input.Completed || drain.Completed.Name == "" ||
		!input.Window.MatchesBackup(input.Completed, input.Window.ReplicaSet, now) || !input.Bridge.MatchesBackup(input.Completed, input.Window.ReplicaSet, now) || !input.Bridge.Found ||
		input.Window.ObservedAt.Before(drain.RecordedAt) || input.Bridge.ObservedAt.Before(input.Window.ObservedAt) ||
		input.Window.IndexSHA256 != drain.Observation.Window.IndexSHA256 || input.Window.Chunks != drain.Observation.Window.Chunks || input.Window.Bytes != drain.Observation.Window.Bytes || input.Window.End != drain.Observation.Window.End ||
		input.Window.Bytes < input.Bridge.Size || !timestampAtLeast(input.Window.End, input.Bridge.End) {
		return false
	}
	if s.backup.Name != "" && input.Completed != s.backup {
		return false
	}
	if s.database != nil && input.Window.ReplicaSet != s.database.id.ReplicaSet {
		return false
	}
	return true
}
