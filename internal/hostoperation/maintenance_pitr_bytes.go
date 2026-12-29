// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceBytesName = "pitr-bytes.verified.json"

type maintenanceBytesRecord struct {
	Schema        string               `json:"schema"`
	OperationID   string               `json:"operationId"`
	RequestSHA256 string               `json:"requestSHA256"`
	BridgeSHA256  string               `json:"bridgeSHA256"`
	InputSHA256   string               `json:"inputSHA256"`
	Receipt       PITRByteVerification `json:"receipt"`
	ReceiptSHA256 string               `json:"receiptSHA256"`
	RecordedAt    time.Time            `json:"recordedAt"`
}

// recordPITRBytes accepts one controller-supplied receipt for the exact bridge
// held by this session. The controller transport must authenticate the sender;
// this host-side record does not itself prove that the provider was read.
func (s *maintenanceSession) recordPITRBytes(ctx context.Context, input PITRVerificationInput, receipt PITRByteVerification) error {
	fail := func() error {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || s.database == nil {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.bridgeFile == nil || s.bytesFile != nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var bridge maintenanceBridgeRecord
	if !decodeAutomationRecord(s.bridgeFile.data, &bridge) || bridge.Input != input {
		s.mu.Unlock()
		return fail()
	}
	bridgeSHA := maintenanceDigest(s.bridgeFile.data)
	s.mu.Unlock()
	if s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	bucket, prefix := maintenanceBackupTarget(s.database.desired.JSON())
	if bucket != s.backupBucket || prefix != s.backupPrefix {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.bridgeFile == nil || s.bytesFile != nil || s.checkJournal() != nil || maintenanceDigest(s.bridgeFile.data) != bridgeSHA || !s.request.fresh(walltime.Now()) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	record := maintenanceBytesRecord{"HostMaintenancePITRBytesV1", s.intent.OperationID, s.request.SHA256(), bridgeSHA, input.SHA256(), receipt, maintenanceDigest(raw), walltime.Now()}
	if !s.validBytesRecord(record, bridge) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceBytesName, record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.bytesFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) checkBytesJournal(dir *os.Root) error {
	if s.bytesFile == nil {
		return nil
	}
	if s.bridgeFile == nil {
		return ErrMaintenanceRequest
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceBytesName, s.bytesFile)
	if err != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceBytesRecord
	var bridge maintenanceBridgeRecord
	if !decodeAutomationRecord(raw, &record) || !decodeAutomationRecord(s.bridgeFile.data, &bridge) || !s.validBytesRecord(record, bridge) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validBytesRecord(record maintenanceBytesRecord, bridge maintenanceBridgeRecord) bool {
	if s == nil || s.bridgeFile == nil || s.backupBucket == "" || s.backupPrefix == "" || record.Schema != "HostMaintenancePITRBytesV1" || record.OperationID != s.intent.OperationID ||
		!s.journalHasRequest(record.RequestSHA256) || record.BridgeSHA256 != maintenanceDigest(s.bridgeFile.data) || record.InputSHA256 != bridge.InputSHA256 ||
		record.Receipt.InputSHA256 != record.InputSHA256 || record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC ||
		record.RecordedAt.Before(bridge.RecordedAt) || record.RecordedAt.After(walltime.Now()) || record.Receipt.ObservedAt.Before(bridge.RecordedAt) ||
		!record.Receipt.Matches(bridge.Input, record.RecordedAt) {
		return false
	}
	raw, err := json.Marshal(record.Receipt)
	if err != nil || record.ReceiptSHA256 != maintenanceDigest(raw) {
		return false
	}
	return record.Receipt.Bucket == s.backupBucket && record.Receipt.Object == s.backupPrefix+"/"+bridge.Input.Bridge.File
}

func maintenanceBackupTarget(raw []byte) (string, string) {
	var target struct {
		Storage struct {
			GCS struct {
				Bucket string `json:"bucket"`
				Prefix string `json:"prefix"`
			} `json:"gcs"`
		} `json:"storage"`
	}
	if json.Unmarshal(raw, &target) != nil {
		return "", ""
	}
	return target.Storage.GCS.Bucket, target.Storage.GCS.Prefix
}
