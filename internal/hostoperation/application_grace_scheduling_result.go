// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// MatchesOriginal checks a response against independently retained original
// access, an admitted signed delegation and authenticated handover. These inputs
// must not be reconstructed from the response. This checks evidence only; it
// grants no mutation, retry or future worker authority.
// The intent digest is an audit reference to the host's signed durable wrapper;
// native custody verifies that file. The result-record digest is recomputed here.
func (r ApplicationGraceSchedulingResult) MatchesOriginal(request ParsedApplicationRotationRequest, grant ApplicationGraceDelegation, access host.AccessConfiguration, original AccessReceipt, handover ApplicationRotationHandoverObservation, started, completed, now time.Time) bool {
	for _, at := range []time.Time{started, completed, now, r.IntentRecordedAt, r.RecordedAt, grant.IssuedAt, grant.ScheduleBefore} {
		if at.IsZero() || at.Location() != time.UTC {
			return false
		}
	}
	if r.Schema != "HostApplicationGraceSchedulingResultV2" || r.RequestSHA256 != request.SHA256() || completed.Before(started) || completed.After(now) || started.Before(grant.IssuedAt) || !now.Before(grant.ScheduleBefore) || !request.fresh(now) || r.IntentRecordedAt.Before(started) || r.RecordedAt.After(completed) {
		return false
	}
	for _, digest := range []string{r.IntentSHA256, r.ResultSHA256, grant.RetirementEvidenceSHA256} {
		if !hashPattern.MatchString(digest) || strings.Trim(digest, "0") == "" {
			return false
		}
	}
	v := request.request.Review
	if grant.Schema != "HostApplicationGraceDelegationV1" || grant.RequestSHA256 != request.SHA256() || grant.ApprovalSHA256 != request.request.ApprovalSHA256 || grant.AuthorizationSHA256 != v.Observation.AuthorizationSHA256 || grant.HandoverSHA256 != handover.SHA256() || grant.RotationOperationID != v.OperationID || grant.ProvisioningOperationID != v.ApplyOperationID || grant.Profile != v.Profile || grant.OldUser != v.ActiveUser || grant.NewUser != v.StandbyUser || grant.GraceHours != 24 || grant.RecentUseSeconds != 300 || !grant.AfterInteractiveExpiry || grant.EndCondition != "slot-locked-or-retirement-metadata-changed" || !grant.ScheduleBefore.After(grant.IssuedAt) || grant.ScheduleBefore.After(grant.IssuedAt.Add(30*time.Second)) || grant.ScheduleBefore.After(request.request.ValidUntil) {
		return false
	}
	grantRaw, err := json.Marshal(grant)
	if err != nil || maintenanceDigest(grantRaw) != r.DelegationSHA256 {
		return false
	}
	originalRaw, err := json.Marshal(original)
	if err != nil {
		return false
	}
	history := applicationAccessHistory{desired: access, receipt: original, digest: maintenanceDigest(originalRaw)}
	expected, err := rotationRetirementTargets(history, request, handover)
	if err != nil || !sameGraceScheduleTargets(expected, r.Desired) {
		return false
	}
	i := r.Scheduled.Intent
	for _, at := range []time.Time{r.Desired.OldBefore.ObservedAt, r.Desired.NewBefore.ObservedAt, i.StartedAt, i.AdministrativeBoundary.ObservedAt, i.OldConnections.StartedAt, i.NewConnections.StartedAt} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(started) || at.After(i.StartedAt) {
			return false
		}
	}
	if !graceSchedulingIntentMatches(request, grant, r.Desired, i, r.IntentRecordedAt) {
		return false
	}
	schedule := applicationGraceSchedule{request: request, desired: r.Desired, intent: i, digest: r.IntentSHA256, recordedAt: r.IntentRecordedAt, scheduleBefore: grant.ScheduleBefore}
	record := applicationGraceScheduledRecord{"HostApplicationGraceScheduledV2", r.IntentSHA256, r.Scheduled, r.RecordedAt}
	if !graceScheduledResultMatches(schedule, record, completed) {
		return false
	}
	raw, err := json.Marshal(record)
	return err == nil && maintenanceDigest(raw) == r.ResultSHA256
}
