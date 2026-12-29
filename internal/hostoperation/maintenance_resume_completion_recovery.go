// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// The authenticated controller supplies these independently read provider
// receipts after the post-resume window has reached the new PITR epoch.
// This is proof data, not a capability to release the maintenance fence.
type maintenanceResumeCompletionRecovery struct {
	Schema        string                         `json:"schema"`
	OperationID   string                         `json:"operationId"`
	BootID        string                         `json:"bootId"`
	RequestSHA256 string                         `json:"requestSHA256"`
	HealthSHA256  string                         `json:"healthSHA256"`
	PITR          PITRByteVerification           `json:"pitr"`
	Route         vmmaintenance.RouteBytes       `json:"route"`
	Boundary      vmmaintenance.ProviderBoundary `json:"boundary"`
}

func (s *maintenanceResumeSession) recoveredVerificationInput(now time.Time) (PITRVerificationInput, bool) {
	if s == nil || s.recovered == nil || !s.request.fresh(now) ||
		s.recovered.RecordedAt.After(now) || !s.recoveredHealthAt(s.recovered.RecordedAt) {
		return PITRVerificationInput{}, false
	}
	return PITRVerificationInput{s.health.RecoveryInput.Completed, s.recovered.Bridge, s.recovered.Window}, true
}

// Provider reads can outlive the thirty-second health sample. Validate its
// historical meaning and exact durable bytes here, leaving live health to the
// completion stage. No timestamp is changed and currentRecoveredHealth still
// refuses an aged sample.
func (s *maintenanceResumeSession) validCompletionRecovery(r maintenanceResumeCompletionRecovery, now time.Time) bool {
	input, ok := s.recoveredVerificationInput(now)
	if !ok || r.Schema != "HostMaintenanceResumeCompletionRecoveryV1" ||
		r.OperationID != s.request.review.OperationID || r.BootID != s.bootID ||
		r.RequestSHA256 != s.request.SHA256() {
		return false
	}
	raw, err := json.Marshal(s.recovered)
	if err != nil || r.HealthSHA256 != maintenanceDigest(raw) {
		return false
	}
	pitr, route, boundary := r.PITR, r.Route, r.Boundary
	pitrRaw, err := json.Marshal(pitr)
	if err != nil || !pitr.Matches(input, now) || pitr.ObservedAt.Before(s.recovered.RecordedAt) ||
		pitr.ObservedAt.Before(input.Bridge.ObservedAt) ||
		pitr.Bucket != s.expected.backupBucket || pitr.Object != s.expected.backupPrefix+"/"+input.Bridge.File ||
		!route.Matches(maintenanceDigest(s.request.request.Review), input.SHA256(), maintenanceDigest(pitrRaw), now) ||
		route.ObservedAt.Before(pitr.VerifiedAt) || route.ValidUntil.After(pitr.ValidUntil) ||
		route.ValidUntil.After(s.request.review.ValidUntil) || input.Window.Chunks < 1 || route.Objects-3 < input.Window.Chunks ||
		!boundary.Matches(maintenanceDigest(s.request.request.Review), s.request.request.ApprovalSHA256, s.request.review.RecoverySHA256, now) ||
		boundary.ObservedAt.Before(route.CompletedAt) {
		return false
	}
	stopped := s.history.stopped
	var originalBytes maintenanceBytesRecord
	var originalRoute maintenanceRouteBytesRecord
	if stopped.bytesFile == nil || stopped.routeBytesFile == nil ||
		!decodeAutomationRecord(stopped.bytesFile.data, &originalBytes) ||
		!decodeAutomationRecord(stopped.routeBytesFile.data, &originalRoute) {
		return false
	}
	// Keep the original bridge generation and content; the full route grows to
	// include independently verified home/DR chunks through the resumed epoch.
	prior := originalBytes.Receipt
	pitr.InputSHA256, pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil =
		prior.InputSHA256, prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil
	return pitr == prior && route.Objects >= originalRoute.Route.Objects &&
		route.DownloadedBytes >= originalRoute.Route.DownloadedBytes
}
