// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import "time"

// Matches checks detached fence receipt data against the authenticated request
// and original boot authorization. It is not evidence of live host custody.
func (r MaintenanceIntent) Matches(request ParsedMaintenanceRequest, authorizationSHA256 string, started, now time.Time) bool {
	return request.fresh(now) && hashPattern.MatchString(authorizationSHA256) &&
		maintenanceReceiptTime(r.CreatedAt, started, now) &&
		!r.CreatedAt.Before(request.request.IssuedAt) &&
		r.Schema == "HostMaintenanceIntentV1" && r.OperationID == request.review.OperationID &&
		r.Action == request.review.Action && r.RequestSHA256 == request.SHA256() &&
		r.AuthorizationSHA256 == authorizationSHA256 &&
		r.RequestLockGeneration == request.request.LockGeneration && validBootNumber(r.LockGeneration) &&
		r.AutomationRecordsSHA256 == request.review.ServiceEvidenceSHA256
}

// Matches binds a refresh receipt to both ends of an unbroken request chain.
// The caller must authenticate the host and independently retain cloud ownership.
func (r MaintenanceRefreshRecord) Matches(previous, next ParsedMaintenanceRequest, started, now time.Time) bool {
	return previous.CanRefresh(next, now) && maintenanceReceiptTime(r.RecordedAt, started, now) &&
		!r.RecordedAt.Before(next.request.IssuedAt) &&
		r.Schema == "HostMaintenanceRefreshV1" && r.OperationID == previous.review.OperationID &&
		r.ApprovalSHA256 == previous.request.ApprovalSHA256 && r.AcquisitionSHA256 == previous.request.AcquisitionSHA256 &&
		r.PreviousRequestSHA256 == previous.SHA256() && r.RequestSHA256 == next.SHA256() &&
		r.PreviousLockSHA256 == previous.prior.SHA256() && r.LockSHA256 == next.prior.SHA256() &&
		r.PreviousGeneration == previous.request.LockGeneration && r.LockGeneration == next.request.LockGeneration
}

func maintenanceReceiptTime(at, started, now time.Time) bool {
	return !started.IsZero() && started.Location() == time.UTC && now.Location() == time.UTC &&
		at.Location() == time.UTC && !at.Before(started) && !at.After(now)
}
