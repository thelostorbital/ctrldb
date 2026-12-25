// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ServiceResumeObservationAuthority supplies new, read-only custody for the
// original acknowledged process. It must authenticate continuous ownership and
// the current host/engine before and after observation. It cannot authorize a
// start or change the original ServiceResumeIntent's deadline.
type ServiceResumeObservationAuthority interface {
	RevalidateResumedObservation(context.Context, ServiceResumedReceipt, time.Time) error
}

// ReobserveRunning checks the exact originally resumed process through its
// retained connection with fresh read-only authority. Start/InspectRunning
// remain consumed and keep their original deadline. An expired original start
// deadline is not itself observation authority; the separate authority below
// must prove current custody. A failed/closed connection cannot be revived.
func (s ServiceResume) ReobserveRunning(ctx context.Context, until time.Time, authority ServiceResumeObservationAuthority) (err error) {
	if s.state == nil || ctx == nil {
		return errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	defer func() {
		if err != nil {
			state.client.Close()
		}
	}()
	now := walltime.Now()
	if !state.attempted || !state.observed || state.running.Schema == "" || authority == nil ||
		ctx.Err() != nil || until.Location() != time.UTC || until.Nanosecond() != 0 ||
		!now.Before(until) || until.Sub(now) > 5*time.Minute {
		return errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	receipt := ServiceResumedReceipt{"HostServiceResumedV1", state.acknowledged, state.running}
	if authority.RevalidateResumedObservation(ctx, receipt, until) != nil {
		return errEngine
	}
	r := state.running
	data, err := state.client.get(ctx, api+"/containers/"+r.Creation.ContainerID+"/json")
	if err != nil {
		return errEngine
	}
	current, err := readMaintenanceService(data, state.body, state.name, state.entrypoint, state.kind, r.Creation, r.ProviderCreatedAt, walltime.Now())
	if err != nil || !state.continuesStop(data) || current.PID != r.PID || !current.ProviderStartedAt.Equal(r.ProviderStartedAt) ||
		authority.RevalidateResumedObservation(ctx, receipt, until) != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return errEngine
	}
	return nil
}
