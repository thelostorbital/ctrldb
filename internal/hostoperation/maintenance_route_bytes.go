// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceRouteBytesName = "recovery-route-bytes.verified.json"

type maintenanceRouteBytesRecord struct {
	Schema          string                   `json:"schema"`
	OperationID     string                   `json:"operationId"`
	RequestSHA256   string                   `json:"requestSHA256"`
	PITRBytesSHA256 string                   `json:"pitrBytesSHA256"`
	Route           vmmaintenance.RouteBytes `json:"route"`
	RouteSHA256     string                   `json:"routeSHA256"`
	RecordedAt      time.Time                `json:"recordedAt"`
}

// recordRouteBytes accepts one controller-supplied provider result after the
// original PITR bridge receipt. The authenticated transport must supply it;
// this method checks its binding and the still-paused native boundary, but it
// cannot independently prove provider bytes or authorize a service signal.
func (s *maintenanceSession) recordRouteBytes(ctx context.Context, proof vmmaintenance.RouteBytes) error {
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
	if s.failed || s.bytesFile == nil || s.routeBytesFile != nil || s.bridgeFile == nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var bridge maintenanceBridgeRecord
	var pitr maintenanceBytesRecord
	if !decodeAutomationRecord(s.bridgeFile.data, &bridge) || !decodeAutomationRecord(s.bytesFile.data, &pitr) {
		s.mu.Unlock()
		return fail()
	}
	bytesSHA := maintenanceDigest(s.bytesFile.data)
	historySHA := maintenanceDigest(s.request.request.Review)
	s.mu.Unlock()
	if !proof.Matches(historySHA, bridge.InputSHA256, pitr.ReceiptSHA256, walltime.Now()) ||
		s.recheckPITRStopBoundary(ctx) != nil || s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := walltime.Now()
	if s.failed || ctx.Err() != nil || !s.request.fresh(now) || s.bytesFile == nil || s.routeBytesFile != nil || s.checkJournal() != nil ||
		maintenanceDigest(s.bytesFile.data) != bytesSHA || !proof.Matches(maintenanceDigest(s.request.request.Review), bridge.InputSHA256, pitr.ReceiptSHA256, now) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > vmmaintenance.MaxRouteBytes {
		s.failed = true
		return ErrMaintenanceRequest
	}
	record := maintenanceRouteBytesRecord{"HostMaintenanceRouteBytesV1", s.intent.OperationID, s.request.SHA256(), bytesSHA,
		proof, maintenanceDigest(raw), now}
	if !s.validRouteBytesRecord(record, bridge, pitr) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceRouteBytesName, record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.routeBytesFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) checkRouteBytesJournal(dir *os.Root) error {
	if s.routeBytesFile == nil {
		return nil
	}
	if s.bytesFile == nil || s.bridgeFile == nil {
		return ErrMaintenanceRequest
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceRouteBytesName, s.routeBytesFile)
	if err != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceRouteBytesRecord
	var bridge maintenanceBridgeRecord
	var pitr maintenanceBytesRecord
	if !decodeAutomationRecord(raw, &record) || !decodeAutomationRecord(s.bridgeFile.data, &bridge) ||
		!decodeAutomationRecord(s.bytesFile.data, &pitr) || !s.validRouteBytesRecord(record, bridge, pitr) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validRouteBytesRecord(record maintenanceRouteBytesRecord, bridge maintenanceBridgeRecord, pitr maintenanceBytesRecord) bool {
	if s == nil || s.bytesFile == nil || s.bridgeFile == nil ||
		record.Schema != "HostMaintenanceRouteBytesV1" || record.OperationID != s.intent.OperationID ||
		!s.journalHasRequest(record.RequestSHA256) || record.PITRBytesSHA256 != maintenanceDigest(s.bytesFile.data) ||
		record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC ||
		record.RecordedAt.Before(pitr.RecordedAt) || record.RecordedAt.After(walltime.Now()) ||
		record.Route.ObservedAt.Before(pitr.RecordedAt) ||
		record.Route.ValidUntil.After(pitr.Receipt.ValidUntil) || record.Route.ValidUntil.After(s.request.review.ValidUntil) ||
		bridge.Input.Window.Chunks < 1 || bridge.Input.Window.Chunks > 19997 || record.Route.Objects-3 < bridge.Input.Window.Chunks ||
		!record.Route.Matches(maintenanceDigest(s.request.request.Review), bridge.InputSHA256, pitr.ReceiptSHA256, record.RecordedAt) {
		return false
	}
	raw, err := json.Marshal(record.Route)
	if err != nil || len(raw) > vmmaintenance.MaxRouteBytes || record.RouteSHA256 != maintenanceDigest(raw) {
		return false
	}
	_, err = vmmaintenance.ParseRouteBytes(raw, record.RecordedAt)
	return err == nil
}
