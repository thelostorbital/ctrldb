// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"time"
)

type backupObserver interface {
	ObservePITRWindow(context.Context, host.PBMStorageConfiguration, hostmongo.BackupIdentity) (hostmongo.PITRWindow, error)
	ObserveBackupProgress(context.Context, host.PBMStorageConfiguration, hostmongo.BackupIdentity) (hostmongo.BackupProgress, error)
	ObserveBackup(context.Context, host.PBMStorageConfiguration, hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error)
	ObservePITRBridge(context.Context, host.PBMStorageConfiguration, hostmongo.BackupIdentity) (hostmongo.PITRBridge, error)
}

func (c *ControllerChannel) monitorBackup(s *InitializedHost, desired host.PBMStorageConfiguration, receipt hostmongo.BackupDispatchReceipt) error {
	if c == nil || c.claim == nil || c.ctx == nil || s == nil || s.claim != c.claim {
		return errControllerChannel
	}
	ctx, cancel := context.WithDeadline(c.ctx, c.claim.record.Request.ExpiresAt)
	defer cancel()
	return monitorHostBackup(ctx, s, desired, receipt, c.claim.Digest(), c.claim.record.Request.ReplicaSet, c.claim.record.Request.ExpiresAt, 5*time.Second, func(report BackupObservation) error {
		c.claim.mu.Lock()
		err := c.claim.check(ctx, walltime.Now())
		if err == nil {
			_, err = pbmWrite(c.claim, fmt.Sprintf("pbm.backup.observation.%04d.json", report.Sequence), report)
		}
		c.claim.mu.Unlock()
		if err != nil {
			return errControllerChannel
		}
		return c.send("backup-observation", report)
	})
}

// Sequential observations only; ownership refreshes use the existing reader
// goroutine. Any read, persistence or stream error stops without redispatch.
func monitorHostBackup(ctx context.Context, reader backupObserver, desired host.PBMStorageConfiguration, receipt hostmongo.BackupDispatchReceipt, claim, replica string, deadline time.Time, interval time.Duration, emit func(BackupObservation) error) error {
	if ctx == nil || ctx.Err() != nil || reader == nil || emit == nil || interval <= 0 || !receipt.Dispatched || !receipt.Acknowledged || !receipt.ReadbackVerified || hostmongo.VerifyBackupCommandIntent(receipt.Intent, desired) != nil || !hashPattern.MatchString(claim) || !walltime.Now().Before(deadline) {
		return errControllerChannel
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	state := BackupObservationState{}
	publish := func(p *hostmongo.BackupProgress, completion *hostmongo.BackupSnapshot, pitr *hostmongo.PITRBridge, window *hostmongo.PITRWindow) error {
		report := BackupObservation{"HostControllerBackupObservationV1", claim, state.sequence + 1, p, completion, pitr, window}
		raw, err := json.Marshal(report)
		if err != nil {
			return errControllerChannel
		}
		next, err := state.Next(raw, claim, receipt, desired, replica, deadline, walltime.Now())
		if err != nil || ctx.Err() != nil || emit(report) != nil || ctx.Err() != nil {
			return errControllerChannel
		}
		state = next
		return nil
	}
	for {
		progress, err := reader.ObserveBackupProgress(ctx, desired, receipt.Intent.Backup)
		if err != nil || publish(&progress, nil, nil, nil) != nil || state.Failed() {
			return errControllerChannel
		}
		if progress.Status == "done" {
			completed, err := reader.ObserveBackup(ctx, desired, receipt.Intent.Backup)
			if err != nil || publish(nil, &completed, nil, nil) != nil {
				return errControllerChannel
			}
			pitrCtx, stop := context.WithDeadline(ctx, completed.ObservedAt.Add(pitrChunkWait(desired)))
			defer stop()
			for {
				bridge, err := reader.ObservePITRBridge(pitrCtx, desired, receipt.Intent.Backup)
				if err != nil || pitrCtx.Err() != nil || publish(nil, nil, &bridge, nil) != nil {
					return errControllerChannel
				}
				if state.BridgeObserved() {
					window, err := reader.ObservePITRWindow(pitrCtx, desired, receipt.Intent.Backup)
					if err != nil || pitrCtx.Err() != nil || publish(nil, nil, nil, &window) != nil {
						return errControllerChannel
					}
					return nil
				} // Metadata only; ownership remains held.
				if waitBackupObservation(pitrCtx, interval) != nil {
					return errControllerChannel
				}
			}
		}
		if waitBackupObservation(ctx, interval) != nil {
			return errControllerChannel
		}
	}
}
func waitBackupObservation(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errControllerChannel
	case <-timer.C:
		return nil
	}
}
