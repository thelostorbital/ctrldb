// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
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
	generation             string
	observedAt, validUntil time.Time
}

func (o maintenanceLockObservation) fresh(target hostlock.Target, now time.Time) bool {
	return o.target == target && target.Valid() && validBootNumber(o.generation) && o.held.Fresh(now) && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

func observeMaintenanceLock(ctx context.Context, target hostlock.Target, resources BootResourceIdentity, previous hostlock.Held, previousGeneration string, metadata, api *http.Client) (maintenanceLockObservation, error) {
	fail := func() (maintenanceLockObservation, error) {
		return maintenanceLockObservation{}, hostlock.ErrHeldUnavailable
	}
	if ctx == nil || ctx.Err() != nil || !previous.Fresh(time.Now().UTC()) || !validBootNumber(previousGeneration) {
		return fail()
	}
	snapshot, err := readHostLockSnapshot(ctx, target, resources, metadata, api)
	if err != nil {
		return fail()
	}
	now := time.Now().UTC()
	held, err := hostlock.ParseHeld(snapshot.raw, target.Project, target.Environment, now)
	if err != nil || !held.Continues(previous, now) || (held.SHA256() == previous.SHA256()) != (snapshot.object.Generation.String() == previousGeneration) {
		return fail()
	}
	until := snapshot.validUntil
	if held.ValidUntil().Before(until) {
		until = held.ValidUntil()
	}
	result := maintenanceLockObservation{target, held, snapshot.object.Generation.String(), snapshot.observedAt, until}
	if !result.fresh(target, time.Now().UTC()) {
		return fail()
	}
	return result, nil
}
