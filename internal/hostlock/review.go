// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostlock

import "time"

// ReviewBinding is the independently approved operation and authenticated
// acquisition expected by a host request. Never derive these expectations from
// the lock being checked. This value alone proves neither approval nor custody.
type ReviewBinding struct {
	Account, Project, Environment, WorkflowID, OperationID  string
	PlanID, ReviewSHA256, ApprovalSHA256, AcquisitionSHA256 string
	AuthorizationValidUntil                                 time.Time
}

// MatchesReview requires exact scope and acquisition, without accepting
// impersonation or extending the reviewed authorization deadline. A successful
// comparison is not provider evidence: the caller must independently read the
// original bucket/object and maintain continuous ownership and host exclusion.
func (h Held) MatchesReview(expected ReviewBinding, now time.Time) bool {
	if !h.Fresh(now) || h.wire.Holder == nil || h.wire.AuthorizationValidUntil == nil {
		return false
	}
	r := h.wire
	return r.Holder.Impersonated == "" &&
		r.Holder.Account == expected.Account && r.Project == expected.Project &&
		r.Environment == expected.Environment && r.WorkflowID == expected.WorkflowID &&
		r.OperationID == expected.OperationID && r.PlanID == expected.PlanID &&
		r.PlanDocumentSHA256 == expected.ReviewSHA256 && r.EnvelopeSHA256 == expected.ApprovalSHA256 &&
		h.acquisition == expected.AcquisitionSHA256 &&
		expected.AuthorizationValidUntil.Location() == time.UTC &&
		r.AuthorizationValidUntil.Equal(expected.AuthorizationValidUntil)
}
