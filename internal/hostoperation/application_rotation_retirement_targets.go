// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"slices"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Read concrete native state under retained publication/handover custody. This
// supplies requested targets only; it grants no mutation or future reaper rights.
func readRotationRetirement(ctx context.Context, d *enrolledDatabase, h applicationAccessHistory, request ParsedApplicationRotationRequest, handover *rotationHandoverCustody) (hostmongo.ApplicationRotationRetirement, error) {
	fail := func() (hostmongo.ApplicationRotationRetirement, error) {
		return hostmongo.ApplicationRotationRetirement{}, ErrApplicationRotationRequest
	}
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || d == nil || d.proof == nil || handover == nil || !request.fresh(now) {
		return fail()
	}
	bounded, cancel := context.WithDeadline(ctx, request.request.ValidUntil)
	defer cancel()
	ctx = bounded
	if h.revalidate(d.root) != nil || d.recheck(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	report, err := handover.report(d.root, request, walltime.Now())
	if err != nil || handover.publication.preparation.AuthorizationSHA256 != d.proof.SHA256() {
		return fail()
	}
	desired, err := rotationRetirementTargets(h, request, report)
	if err != nil {
		return fail()
	}
	oldExpected, newExpected := desired.OldBefore, desired.NewBefore
	desired.OldBefore, err = hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, desired.Old)
	if err != nil || !rotationSameUser(oldExpected, desired.OldBefore) || desired.OldBefore.State != "active" || desired.OldBefore.ObservedAt.Before(report.ObservedAt) {
		return fail()
	}
	desired.NewBefore, err = hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, desired.New)
	if err != nil || !rotationSameUser(newExpected, desired.NewBefore) || desired.NewBefore.State != "active" || desired.NewBefore.ObservedAt.Before(report.ObservedAt) || ctx.Err() != nil || d.recheck(ctx) != nil || h.revalidate(d.root) != nil || handover.check(d.root, request, walltime.Now()) != nil || ctx.Err() != nil {
		return fail()
	}
	return desired, nil
}

// Pure target mapping after handover authentication. No caller-selected user,
// role, database, grace interval or idle exception is accepted independently.
func rotationRetirementTargets(h applicationAccessHistory, request ParsedApplicationRotationRequest, report ApplicationRotationHandoverObservation) (hostmongo.ApplicationRotationRetirement, error) {
	fail := func() (hostmongo.ApplicationRotationRetirement, error) {
		return hostmongo.ApplicationRotationRetirement{}, ErrApplicationRotationRequest
	}
	review := request.request.Review
	_, validPolicy := rotationReviewLifetime(review)
	if review.Schema != "ApplicationRotationReviewV2" || review.Lifecycle == nil || !validPolicy || !report.Converged || report.Second == nil || report.Second.RequestSHA256 != request.SHA256() || h.digest != review.Observation.OriginalReceiptSHA256 || h.desired.SHA256() != review.Observation.ConfigurationSHA256 {
		return fail()
	}
	profiles := h.desired.Profiles()
	if len(profiles) == 0 || len(profiles) != len(h.receipt.Profiles) || len(profiles) != len(report.Second.Users.Pairs) || len(profiles) != len(review.Observation.Pairs) {
		return fail()
	}
	desired := hostmongo.ApplicationRotationRetirement{OperationID: review.OperationID, Mode: review.Lifecycle.RetirementMode, GraceHours: review.Lifecycle.GraceHours, AllowIdle: review.Lifecycle.AllowIdle}
	for i, p := range profiles {
		original, pair, reviewed := h.receipt.Profiles[i], report.Second.Users.Pairs[i], review.Observation.Pairs[i]
		if original.Profile != p.Name || pair.Profile != p.Name || reviewed.Profile != p.Name {
			return fail()
		}
		a := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: slices.Clone(p.Databases), OperationID: original.Identity.OperationID}
		b := hostmongo.ApplicationUser{Name: p.StandbyUser, Role: p.Role, Databases: slices.Clone(p.Databases), OperationID: original.Standby.OperationID}
		desired.Users = append(desired.Users, a, b)
		if p.Name != review.Profile {
			continue
		}
		if pair.A.User != a.Name || pair.B.User != b.Name || pair.A.UserID != reviewed.A.UserID || pair.B.UserID != reviewed.B.UserID || pair.A.UserID == pair.B.UserID || pair.A.OperationID != a.OperationID || pair.B.OperationID != b.OperationID || pair.A.State != "active" || pair.B.State != "active" {
			return fail()
		}
		desired.Old, desired.New, desired.OldBefore, desired.NewBefore = a, b, pair.A, pair.B
		if review.ActiveUser == b.Name {
			desired.Old, desired.New, desired.OldBefore, desired.NewBefore = b, a, pair.B, pair.A
		}
		if desired.Old.Name != review.ActiveUser || desired.New.Name != review.StandbyUser {
			return fail()
		}
	}
	if desired.Old.Name == "" || desired.New.Name == "" {
		return fail()
	}
	return desired, nil
}
