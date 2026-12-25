// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// drainPITR retains the authenticated paused index. The original completed
// backup observation arrives with the subsequent bridge receipt; this command
// neither invents that observation nor certifies recoverable object bytes.
func (s *maintenanceControllerSession) drainPITR(until time.Time) (hostmongo.PBMPITRDrainObservation, error) {
	if s == nil {
		return hostmongo.PBMPITRDrainObservation{}, s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.paused == nil || s.drained != nil {
		s.failed = true
		s.mu.Unlock()
		return hostmongo.PBMPITRDrainObservation{}, s.refuseReceiptCommand()
	}
	request, started, paused := s.request.SHA256(), s.last, *s.paused
	replica := s.history.basis.boot.grant.Configuration().ReplicaSet
	s.mu.Unlock()
	var observed hostmongo.PBMPITRDrainObservation
	_, err := s.exchange("drain-pitr", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		if ctx.Err() != nil || s.request.SHA256() != request || !canonicalGrowthRecord(result.Receipt, &observed) ||
			!validMaintenanceDrainReceipt(observed, paused, replica, started, result.CompletedAt) ||
			!validMaintenanceDrainReceipt(observed, paused, replica, started, s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := observed
		s.drained = &copy
		return nil
	})
	if err != nil {
		return hostmongo.PBMPITRDrainObservation{}, err
	}
	return observed, nil
}

func validMaintenanceDrainReceipt(observed hostmongo.PBMPITRDrainObservation, paused hostmongo.PBMPITRMaintenanceState, replica string, started, now time.Time) bool {
	p, current, window := paused.Storage, observed.Paused.Storage, observed.Window
	backup := window.Backup
	atLeast := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment >= b.Increment
	}
	objectID := func(s string) bool {
		return len(s) == 24 && strings.Trim(s, "0123456789abcdef") == "" && s != strings.Repeat("0", 24)
	}
	if !iamValidUTC(started) || !iamValidUTC(now) || now.Before(started) || paused.Enabled ||
		!validMaintenancePauseReceipt(observed.Paused, p.ConfigurationSHA256, p.ManifestSHA256, started, now) ||
		current.ConfigID != p.ConfigID || current.DocumentSHA256 != p.DocumentSHA256 || current.Epoch != p.Epoch ||
		!atLeast(current.ClusterTime, p.ClusterTime) || current.ObservedAt.Before(p.ObservedAt) ||
		replica == "" || window.ReplicaSet != replica || !objectID(backup.MetadataID) || !objectID(backup.OperationID) ||
		backup.Name != "ctrldb-"+backup.OperationID || !storageSHA256Pattern.MatchString(backup.MetadataSHA256) ||
		backup.ConfigurationSHA256 != p.ConfigurationSHA256 || backup.Size < 1 ||
		!iamValidUTC(backup.StartedAt) || !iamValidUTC(backup.CompletedAt) || !iamValidUTC(backup.ObservedAt) ||
		backup.StartedAt.After(backup.CompletedAt) || backup.CompletedAt.After(backup.ObservedAt) ||
		backup.FirstWrite.Seconds == 0 || !atLeast(backup.LastWrite, backup.FirstWrite) ||
		backup.ObservedAt != window.ObservedAt || !iamValidUTC(window.ObservedAt) || window.ObservedAt.Before(started) ||
		window.ObservedAt.Before(p.ObservedAt) || window.ObservedAt.After(current.ObservedAt) ||
		window.Chunks < 1 || window.Chunks > 4096 || window.Bytes < int64(window.Chunks) || !storageSHA256Pattern.MatchString(window.IndexSHA256) ||
		!atLeast(window.End, current.Epoch) || !atLeast(window.End, backup.LastWrite) || window.End == backup.LastWrite ||
		!atLeast(window.ClusterTime, window.End) || !atLeast(current.ClusterTime, window.ClusterTime) ||
		int64(window.ClusterTime.Seconds) < window.ObservedAt.Unix()-30 || int64(window.ClusterTime.Seconds) > window.ObservedAt.Unix()+30 ||
		!iamValidUTC(observed.ObservedAt) || observed.ObservedAt.Before(current.ObservedAt) || observed.ObservedAt.After(now) ||
		now.Sub(window.ObservedAt) > 30*time.Second {
		return false
	}
	return true
}
