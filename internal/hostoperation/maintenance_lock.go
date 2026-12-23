// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// This observation proves a current provider read, not maintenance admission.
// The caller authenticates the expected acquisition through its fresh reviewed
// operation and retains the host automation gate throughout dispatch. On any
// failure it must fence the operation, never retry with a new prior record.
// The prior generation comes from the controller's verified acquisition read
// or this observer's previous result; identical bytes in a new generation do
// not prove uninterrupted ownership.
type maintenanceLockObservation struct {
	target                 hostlock.Target
	held                   hostlock.Held
	review                 hostlock.ReviewBinding
	generation             string
	observedAt, validUntil time.Time
}

func (o maintenanceLockObservation) fresh(target hostlock.Target, now time.Time) bool {
	return o.target == target && target.Valid() && o.review.Project == target.Project && o.review.Environment == target.Environment && validBootNumber(o.generation) && o.held.MatchesReview(o.review, now) && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

func observeMaintenanceLock(ctx context.Context, target hostlock.Target, resources BootResourceIdentity, review hostlock.ReviewBinding, previous hostlock.Held, previousGeneration string, metadata, api *http.Client) (maintenanceLockObservation, error) {
	fail := func() (maintenanceLockObservation, error) {
		return maintenanceLockObservation{}, hostlock.ErrHeldUnavailable
	}
	if ctx == nil || ctx.Err() != nil || review.Project != target.Project || review.Environment != target.Environment || !previous.MatchesReview(review, walltime.Now()) || !validBootNumber(previousGeneration) {
		return fail()
	}
	snapshot, err := readHostLockSnapshot(ctx, target, resources, metadata, api)
	if err != nil {
		return fail()
	}
	now := walltime.Now()
	held, err := hostlock.ParseHeld(snapshot.raw, target.Project, target.Environment, now)
	if err != nil || !held.MatchesReview(review, now) || !held.Continues(previous, now) || (held.SHA256() == previous.SHA256()) != (snapshot.object.Generation.String() == previousGeneration) {
		return fail()
	}
	until := snapshot.validUntil
	if held.ValidUntil().Before(until) {
		until = held.ValidUntil()
	}
	result := maintenanceLockObservation{target, held, review, snapshot.object.Generation.String(), snapshot.observedAt, until}
	if !result.fresh(target, walltime.Now()) {
		return fail()
	}
	return result, nil
}
