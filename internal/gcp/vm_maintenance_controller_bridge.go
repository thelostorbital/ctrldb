// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// bridgePITR binds the host's original completion observation to the retained
// drained backup and unchanged index. Independent verification of the referenced
// storage objects is still required before any service or provider mutation.
func (s *maintenanceControllerSession) bridgePITR(until time.Time) (hostoperation.PITRVerificationInput, error) {
	if s == nil {
		return hostoperation.PITRVerificationInput{}, s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.drained == nil || s.bridged != nil {
		s.failed = true
		s.mu.Unlock()
		return hostoperation.PITRVerificationInput{}, s.refuseReceiptCommand()
	}
	request, started, drained := s.request.SHA256(), s.last, *s.drained
	replica := s.history.basis.boot.grant.Configuration().ReplicaSet
	s.mu.Unlock()
	var input hostoperation.PITRVerificationInput
	_, err := s.exchange("bridge-pitr", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		if ctx.Err() != nil || s.request.SHA256() != request || !canonicalGrowthRecord(result.Receipt, &input) ||
			!validMaintenanceBridgeReceipt(input, drained, replica, started, result.CompletedAt) ||
			!validMaintenanceBridgeReceipt(input, drained, replica, started, s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := input
		s.bridged = &copy
		return nil
	})
	if err != nil {
		return hostoperation.PITRVerificationInput{}, err
	}
	return input, nil
}

func validMaintenanceBridgeReceipt(input hostoperation.PITRVerificationInput, drained hostmongo.PBMPITRDrainObservation, replica string, started, now time.Time) bool {
	original, window, bridge := input.Completed, input.Window, input.Bridge
	prior := drained.Window
	// Only the observation time may differ between snapshots of the same
	// completed backup. The original observation is supplied by the host receipt,
	// never reconstructed from the newer drained snapshot.
	comparison := prior.Backup
	comparison.ObservedAt = original.ObservedAt
	if !iamValidUTC(started) || !iamValidUTC(now) || now.Before(started) ||
		!iamValidUTC(original.ObservedAt) || original.ObservedAt.Before(original.CompletedAt) || !original.ObservedAt.Before(prior.ObservedAt) ||
		comparison != original || !window.MatchesBackup(original, replica, now) || !bridge.MatchesBackup(original, replica, now) || !bridge.Found ||
		window.ObservedAt.Before(started) || window.ObservedAt.Before(drained.ObservedAt) || bridge.ObservedAt.Before(window.ObservedAt) ||
		window.IndexSHA256 != prior.IndexSHA256 || window.Chunks != prior.Chunks || window.Bytes != prior.Bytes || window.End != prior.End ||
		window.Chunks < 1 || window.Bytes < bridge.Size {
		return false
	}
	atLeast := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment >= b.Increment
	}
	return atLeast(window.ClusterTime, prior.ClusterTime) && atLeast(window.End, bridge.End)
}
