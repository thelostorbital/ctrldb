// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// rotationHandoverCustody is historical evidence created only after native
// convergence under retained custody. It cannot be restored from public JSON.
// Fresh retirement reads remain mandatory; retaining this record never extends
// either connection sample's live observation window.
type rotationHandoverCustody struct {
	data        []byte
	digest      string
	publication *rotationPublishedHistory
}

type rotationRetainedHandover struct {
	Schema        string                                 `json:"schema"`
	RequestSHA256 string                                 `json:"requestSHA256"`
	StartedAt     time.Time                              `json:"startedAt"`
	AcceptedAt    time.Time                              `json:"acceptedAt"`
	Report        ApplicationRotationHandoverObservation `json:"report"`
}

func (s *ApplicationRotationCustody) retainHandover(report ApplicationRotationHandoverObservation, publication *rotationPublishedHistory, ack applicationRotationRestart, started, accepted time.Time) error {
	if s == nil || s.native == nil || s.native.proof == nil || publication == nil || publication.files[5] == nil || !report.Converged || report.Second == nil || report.Acknowledgement != ack.value || report.AcknowledgementSHA256 != ack.digest || !publication.matchesOriginal(s.history) || publication.preparation.AuthorizationSHA256 != s.native.proof.SHA256() || publication.check(s.root) != nil {
		return ErrApplicationRotationRequest
	}
	if report.Second.PublicationSHA256 != maintenanceDigest(publication.files[5].data) || report.Second.PublishedVersion != publication.result.Version || report.Second.PreviousVersion != publication.publication.PreviousVersion || !report.MatchesOriginal(s.request, s.native.proof, s.history.desired, s.history.receipt, started, accepted, accepted) {
		return ErrApplicationRotationRequest
	}
	record := rotationRetainedHandover{"HostApplicationRotationRetainedHandoverV1", s.request.SHA256(), started, accepted, report}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > 128<<10 {
		return ErrApplicationRotationRequest
	}
	state := &rotationHandoverCustody{raw, maintenanceDigest(raw), publication}
	if state.check(s.root, s.request, accepted) != nil {
		return ErrApplicationRotationRequest
	}
	s.handover = state
	return nil
}

func (h *rotationHandoverCustody) check(root *os.Root, request ParsedApplicationRotationRequest, now time.Time) error {
	if h == nil || h.publication == nil || len(h.data) == 0 || len(h.data) > 128<<10 || maintenanceDigest(h.data) != h.digest || !request.fresh(now) || now.Location() != time.UTC || h.publication.check(root) != nil {
		return ErrApplicationRotationRequest
	}
	var record rotationRetainedHandover
	if json.Unmarshal(h.data, &record) != nil {
		return ErrApplicationRotationRequest
	}
	raw, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, h.data) || record.Schema != "HostApplicationRotationRetainedHandoverV1" || record.RequestSHA256 != request.SHA256() || record.AcceptedAt.IsZero() || record.AcceptedAt.Location() != time.UTC || now.Before(record.AcceptedAt) || !record.Report.Converged || record.Report.Second == nil || !record.AcceptedAt.Before(record.Report.ValidUntil) {
		return ErrApplicationRotationRequest
	}
	return nil
}

// A new recovery observation consumes restart testimony and old controller
// evidence. Previously measured handover stays historical under the same
// request and publication custody; it supplies no fresh recovery or user proof.
// Caller holds mu and has just revalidated native ownership and local records.
func (s *ApplicationRotationCustody) retainRecovery(result ApplicationRotationRecoveryObservation, storage host.PBMStorageConfiguration) {
	s.recovery = &result
	s.recoveryStorage = storage
	s.evidence = nil
	s.retirementEvidence = nil
	s.clearGraceAdmission()
	s.restart = nil
}

func (h *rotationHandoverCustody) report(root *os.Root, request ParsedApplicationRotationRequest, now time.Time) (ApplicationRotationHandoverObservation, error) {
	if h.check(root, request, now) != nil {
		return ApplicationRotationHandoverObservation{}, ErrApplicationRotationRequest
	}
	var record rotationRetainedHandover
	if json.Unmarshal(h.data, &record) != nil {
		return ApplicationRotationHandoverObservation{}, ErrApplicationRotationRequest
	}
	return record.Report, nil
}
