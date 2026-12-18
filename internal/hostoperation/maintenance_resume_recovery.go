// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// Supplied only by the authenticated controller command after its independent
// provider reads. Validation binds those claims; it does not perform the reads
// or give this plain value authority to change PITR.
type maintenanceResumeRecovery struct {
	Schema        string                         `json:"schema"`
	OperationID   string                         `json:"operationId"`
	BootID        string                         `json:"bootId"`
	RequestSHA256 string                         `json:"requestSHA256"`
	HealthSHA256  string                         `json:"healthSHA256"`
	PITR          PITRByteVerification           `json:"pitr"`
	Route         vmmaintenance.RouteBytes       `json:"route"`
	Boundary      vmmaintenance.ProviderBoundary `json:"boundary"`
}

func (s *maintenanceResumeSession) validResumeRecovery(r maintenanceResumeRecovery, now time.Time) bool {
	if s == nil || s.health == nil || s.history == nil || s.history.stopped == nil ||
		!s.request.fresh(now) || r.Schema != "HostMaintenanceResumeRecoveryV1" ||
		r.OperationID != s.request.review.OperationID || r.BootID != s.bootID || r.RequestSHA256 != s.request.SHA256() {
		return false
	}
	h := s.health
	raw, err := json.Marshal(h)
	if err != nil || r.HealthSHA256 != maintenanceDigest(raw) ||
		h.Schema != "HostMaintenanceResumeHealthV1" ||
		h.OperationID != r.OperationID || h.BootID != r.BootID ||
		(h.RequestSHA256 != r.RequestSHA256 && !s.journal.hasRequest(h.RequestSHA256)) ||
		h.Health.AuthorizationSHA256 != s.history.stopped.intent.AuthorizationSHA256 ||
		!h.Health.PrimaryAvailable || !h.Health.PBMAgentAvailable || !h.Health.PBMStorageReachable || !h.Health.PBMStorageConfigured ||
		h.Paused.Paused.Enabled || s.history.stopped.stopSealFile == nil || h.StopSealSHA256 != maintenanceDigest(s.history.stopped.stopSealFile.data) ||
		h.RecordedAt.IsZero() || h.RecordedAt.After(now) || now.Sub(h.RecordedAt) > MaintenanceResumeEvidenceLifetime {
		return false
	}
	var recorded maintenanceResumeRecord
	if s.journal == nil || len(s.journal.records) < 9 || s.journal.revalidate() != nil ||
		!decodeAutomationRecord(s.journal.records[8].data, &recorded) || !bytes.Equal(recorded.Payload, raw) {
		return false
	}
	pitr, route, boundary := r.PITR, r.Route, r.Boundary
	input := h.RecoveryInput
	pitrRaw, err := json.Marshal(pitr)
	if err != nil || !pitr.Matches(input, now) || pitr.ObservedAt.Before(h.RecordedAt) ||
		pitr.Bucket != s.expected.backupBucket || pitr.Object != s.expected.backupPrefix+"/"+input.Bridge.File ||
		!route.Matches(maintenanceDigest(s.request.request.Review), input.SHA256(), maintenanceDigest(pitrRaw), now) ||
		route.ObservedAt.Before(pitr.VerifiedAt) || route.ValidUntil.After(pitr.ValidUntil) ||
		route.ValidUntil.After(s.request.review.ValidUntil) || input.Window.Chunks < 1 || route.Objects-3 < input.Window.Chunks ||
		!boundary.Matches(maintenanceDigest(s.request.request.Review), s.request.request.ApprovalSHA256, s.request.review.RecoverySHA256, now) ||
		boundary.ObservedAt.Before(route.CompletedAt) {
		return false
	}
	// New reads must confirm the same immutable generations and bytes selected
	// before the stop, rather than silently selecting a replacement recovery.
	var originalBytes maintenanceBytesRecord
	var originalRoute maintenanceRouteBytesRecord
	stopped := s.history.stopped
	if stopped.bytesFile == nil || stopped.routeBytesFile == nil ||
		!decodeAutomationRecord(stopped.bytesFile.data, &originalBytes) ||
		!decodeAutomationRecord(stopped.routeBytesFile.data, &originalRoute) {
		return false
	}
	prior := originalBytes.Receipt
	pitr.InputSHA256, pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil = prior.InputSHA256, prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil
	return pitr == prior &&
		route.SelectedPairsSHA256 == originalRoute.Route.SelectedPairsSHA256 &&
		route.VerifiedPairsSHA256 == originalRoute.Route.VerifiedPairsSHA256 &&
		route.Objects == originalRoute.Route.Objects && route.DownloadedBytes == originalRoute.Route.DownloadedBytes
}
