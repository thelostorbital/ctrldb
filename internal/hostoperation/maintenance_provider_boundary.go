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

const maintenanceProviderBoundaryName = "provider-boundary.verified.json"

type maintenanceProviderBoundaryRecord struct {
	Schema           string                         `json:"schema"`
	OperationID      string                         `json:"operationId"`
	RequestSHA256    string                         `json:"requestSHA256"`
	RouteBytesSHA256 string                         `json:"routeBytesSHA256"`
	Boundary         vmmaintenance.ProviderBoundary `json:"boundary"`
	BoundarySHA256   string                         `json:"boundarySHA256"`
	RecordedAt       time.Time                      `json:"recordedAt"`
	ValidUntil       time.Time                      `json:"validUntil"`
}

// The authenticated command supplies current provider checks only after the
// complete byte receipt is durable. A separate service-stop authority must
// later consume this evidence and recheck native quiescence before any signal.
func (s *maintenanceSession) recordProviderBoundary(ctx context.Context, boundary vmmaintenance.ProviderBoundary) error {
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
	if s.failed || s.routeBytesFile == nil || s.providerBoundaryFile != nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var route maintenanceRouteBytesRecord
	if !decodeAutomationRecord(s.routeBytesFile.data, &route) {
		s.mu.Unlock()
		return fail()
	}
	routeSHA := maintenanceDigest(s.routeBytesFile.data)
	s.mu.Unlock()
	// Recording grants nothing by itself: stopServices rechecks paused PITR,
	// the owner and the database before it signals. Repeating those checks here
	// took 18 s of the one-minute provider check (live attempt 176).
	if ctx.Err() != nil || !boundary.Matches(maintenanceDigest(s.request.request.Review), s.request.request.ApprovalSHA256, s.request.review.RecoverySHA256, walltime.Now()) {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || ctx.Err() != nil || !s.request.fresh(walltime.Now()) || s.routeBytesFile == nil || s.providerBoundaryFile != nil || s.checkJournal() != nil || maintenanceDigest(s.routeBytesFile.data) != routeSHA {
		s.failed = true
		return ErrMaintenanceRequest
	}
	raw, err := json.Marshal(boundary)
	if err != nil || len(raw) > vmmaintenance.MaxProviderBoundaryBytes {
		s.failed = true
		return ErrMaintenanceRequest
	}
	until := boundary.ValidUntil
	for _, bound := range []time.Time{route.Route.ValidUntil, s.request.review.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	record := maintenanceProviderBoundaryRecord{"HostMaintenanceProviderBoundaryV1", s.intent.OperationID, s.request.SHA256(), routeSHA,
		boundary, maintenanceDigest(raw), walltime.Now(), until}
	if !s.validProviderBoundaryRecord(record, route) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceProviderBoundaryName, record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.providerBoundaryFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validProviderBoundaryRecord(record maintenanceProviderBoundaryRecord, route maintenanceRouteBytesRecord) bool {
	if s == nil || s.routeBytesFile == nil || record.Schema != "HostMaintenanceProviderBoundaryV1" || record.OperationID != s.intent.OperationID ||
		!s.journalHasRequest(record.RequestSHA256) || record.RouteBytesSHA256 != maintenanceDigest(s.routeBytesFile.data) ||
		record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC || record.RecordedAt.Before(route.RecordedAt) || record.RecordedAt.After(walltime.Now()) ||
		record.Boundary.ObservedAt.Before(route.RecordedAt) || record.ValidUntil.Location() != time.UTC || !record.RecordedAt.Before(record.ValidUntil) ||
		!route.Route.ValidAt(record.RecordedAt) || !record.Boundary.Matches(maintenanceDigest(s.request.request.Review), s.request.request.ApprovalSHA256, s.request.review.RecoverySHA256, record.RecordedAt) {
		return false
	}
	until := record.Boundary.ValidUntil
	for _, bound := range []time.Time{route.Route.ValidUntil, s.request.review.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	raw, err := json.Marshal(record.Boundary)
	return err == nil && len(raw) <= vmmaintenance.MaxProviderBoundaryBytes && record.BoundarySHA256 == maintenanceDigest(raw) && record.ValidUntil.Equal(until)
}

func (s *maintenanceSession) checkProviderBoundaryJournal(dir *os.Root) error {
	if s.providerBoundaryFile == nil {
		return nil
	}
	if s.routeBytesFile == nil {
		return ErrMaintenanceRequest
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceProviderBoundaryName, s.providerBoundaryFile)
	if err != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceProviderBoundaryRecord
	var route maintenanceRouteBytesRecord
	if !decodeAutomationRecord(raw, &record) || !decodeAutomationRecord(s.routeBytesFile.data, &route) || !s.validProviderBoundaryRecord(record, route) {
		return ErrMaintenanceRequest
	}
	return nil
}
