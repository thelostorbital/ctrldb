// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// recheckPITRStopBoundary is a read-only check for the immediate service-stop
// edge. It does not establish base-backup, DR-copy, restore or controller
// authority, and cannot by itself authorize a signal. The retained automation
// gate and live owner are checked on both sides of the native reads.
func (s *maintenanceSession) recheckPITRStopBoundary(ctx context.Context) error {
	fail := func() error {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || s.database == nil {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.pauseFiles[1] == nil || s.drainFile == nil || s.bridgeFile == nil || s.bytesFile == nil || s.checkJournal() != nil {
		s.mu.Unlock()
		return fail()
	}
	var pause maintenancePauseOutcomeRecord
	var drain maintenanceDrainRecord
	var bridge maintenanceBridgeRecord
	var bytes maintenanceBytesRecord
	if !decodeAutomationRecord(s.pauseFiles[1].data, &pause) || !decodeAutomationRecord(s.drainFile.data, &drain) ||
		!decodeAutomationRecord(s.bridgeFile.data, &bridge) || !decodeAutomationRecord(s.bytesFile.data, &bytes) {
		s.mu.Unlock()
		return fail()
	}
	s.mu.Unlock()
	if s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	d := s.database
	backup := hostmongo.BackupIdentity{Name: s.backup.Name, OperationID: s.backup.OperationID}
	current, err := hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, pause.Paused, backup)
	if err != nil {
		return fail()
	}
	currentBridge, err := hostmongo.ObservePBMPITRBridge(ctx, d.id, d.ca, d.password, d.desired, backup)
	if err != nil {
		return fail()
	}
	after, err := hostmongo.ObservePBMPITRDrain(ctx, d.id, d.ca, d.password, d.desired, pause.Paused, backup)
	if err != nil || s.revalidate(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := walltime.Now()
	if s.failed || ctx.Err() != nil || s.gate.check(ctx) != nil || s.checkJournal() != nil || !s.request.fresh(now) ||
		!maintenancePITRContinuity(pause, drain, bridge, bytes, current, currentBridge, s.backupBucket, s.backupPrefix, d.id.ReplicaSet, now) ||
		!maintenancePITRDrainBracket(current, after, currentBridge, drain.Completed, d.id.ReplicaSet, now) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

// The second native drain read must still see empty operation locks (enforced
// by ObservePBMPITRDrain) and the identical paused document and chunk index.
// It brackets the intervening bridge read rather than inferring continuity
// from one observation.
func maintenancePITRDrainBracket(before, after hostmongo.PBMPITRDrainObservation, bridge hostmongo.PITRBridge, backup hostmongo.BackupSnapshot, replica string, now time.Time) bool {
	if bridge.ObservedAt.Before(before.ObservedAt) || !after.Window.MatchesBackup(backup, replica, now) || after.Paused.Enabled ||
		after.Paused.Storage.ConfigID != before.Paused.Storage.ConfigID ||
		after.Paused.Storage.DocumentSHA256 != before.Paused.Storage.DocumentSHA256 ||
		after.Paused.Storage.ConfigurationSHA256 != before.Paused.Storage.ConfigurationSHA256 ||
		after.Paused.Storage.ManifestSHA256 != before.Paused.Storage.ManifestSHA256 ||
		after.Paused.Storage.Epoch != before.Paused.Storage.Epoch ||
		!timestampAtLeast(after.Paused.Storage.ClusterTime, before.Paused.Storage.ClusterTime) ||
		after.Paused.Storage.ObservedAt.Before(bridge.ObservedAt) ||
		after.Window.IndexSHA256 != before.Window.IndexSHA256 || after.Window.Chunks != before.Window.Chunks ||
		after.Window.Bytes != before.Window.Bytes || after.Window.End != before.Window.End ||
		!timestampAtLeast(after.Window.ClusterTime, before.Window.ClusterTime) ||
		after.Window.ObservedAt.Before(bridge.ObservedAt) || after.ObservedAt.Before(after.Window.ObservedAt) ||
		after.ObservedAt.Before(after.Paused.Storage.ObservedAt) || after.ObservedAt.After(now) {
		return false
	}
	return true
}

// The historical byte proof is accepted only while it remains fresh and the
// newly read native metadata is still exactly the verified paused index and
// bridge. Observation timestamps and cluster clock may advance; identities,
// indexed bytes, and the pause configuration may not.
func maintenancePITRContinuity(pause maintenancePauseOutcomeRecord, drain maintenanceDrainRecord, bridge maintenanceBridgeRecord, bytes maintenanceBytesRecord, current hostmongo.PBMPITRDrainObservation, currentBridge hostmongo.PITRBridge, bucket, prefix, replica string, now time.Time) bool {
	if now.IsZero() || now.Location() != time.UTC || bucket == "" || prefix == "" || replica == "" ||
		!bytes.Receipt.Matches(bridge.Input, now) || bytes.Receipt.Bucket != bucket || bytes.Receipt.Object != prefix+"/"+bridge.Input.Bridge.File ||
		!current.Window.MatchesBackup(drain.Completed, replica, now) || !currentBridge.MatchesBackup(drain.Completed, replica, now) ||
		current.Paused.Enabled || current.Paused.Storage.ConfigID != pause.Paused.Storage.ConfigID ||
		current.Paused.Storage.DocumentSHA256 != pause.Paused.Storage.DocumentSHA256 || current.Paused.Storage.ConfigurationSHA256 != pause.Paused.Storage.ConfigurationSHA256 ||
		current.Paused.Storage.ManifestSHA256 != pause.Paused.Storage.ManifestSHA256 || current.Paused.Storage.Epoch != pause.Paused.Storage.Epoch ||
		!timestampAtLeast(current.Paused.Storage.ClusterTime, drain.Observation.Paused.Storage.ClusterTime) ||
		current.Paused.Storage.ObservedAt.Before(bytes.RecordedAt) || current.Paused.Storage.ObservedAt.After(now) ||
		current.Window.ObservedAt.Before(bytes.RecordedAt) || current.ObservedAt.Before(current.Window.ObservedAt) ||
		current.ObservedAt.Before(current.Paused.Storage.ObservedAt) || current.ObservedAt.After(now) ||
		currentBridge.ObservedAt.Before(current.Window.ObservedAt) ||
		current.Window.IndexSHA256 != bridge.Input.Window.IndexSHA256 || current.Window.Chunks != bridge.Input.Window.Chunks ||
		current.Window.Bytes != bridge.Input.Window.Bytes || current.Window.End != bridge.Input.Window.End ||
		currentBridge.MetadataID != bridge.Input.Bridge.MetadataID || currentBridge.MetadataSHA256 != bridge.Input.Bridge.MetadataSHA256 ||
		currentBridge.File != bridge.Input.Bridge.File || currentBridge.Start != bridge.Input.Bridge.Start ||
		currentBridge.End != bridge.Input.Bridge.End || currentBridge.Size != bridge.Input.Bridge.Size {
		return false
	}
	return true
}
