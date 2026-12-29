// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestMaintenanceResumeHealthRequiresUnchangedPausedRecovery(t *testing.T) {
	_, _, _, original := drainJournalFixture(t)
	now := time.Now().UTC()
	observed := original.Observation
	observed.Window.ObservedAt = now.Add(-2 * time.Second)
	observed.Window.Backup.ObservedAt = observed.Window.ObservedAt
	observed.Window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}
	observed.Paused.Storage.ObservedAt = now.Add(-time.Second)
	observed.Paused.Storage.ClusterTime = observed.Window.ClusterTime
	observed.ObservedAt = now
	if !samePausedRecovery(original, observed, "rs0", now) {
		t.Fatal("unchanged paused recovery refused")
	}
	for _, mutate := range []func(*hostmongo.PBMPITRDrainObservation){
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Enabled = true },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.ConfigID = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.DocumentSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.ConfigurationSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.ManifestSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.Epoch.Increment++ },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.ClusterTime = hostmongo.Timestamp{} },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Paused.Storage.ObservedAt = now.Add(-time.Minute) },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.Backup.MetadataSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.Backup.OperationID = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.ReplicaSet = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.Chunks++ },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.Bytes++ },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.IndexSHA256 = "foreign" },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.End.Increment++ },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.ObservedAt = now.Add(time.Second) },
		func(r *hostmongo.PBMPITRDrainObservation) { r.Window.ClusterTime.Seconds++ },
		func(r *hostmongo.PBMPITRDrainObservation) { r.ObservedAt = now.Add(-time.Minute) },
		func(r *hostmongo.PBMPITRDrainObservation) { r.ObservedAt = now.Add(time.Second) },
	} {
		bad := observed
		mutate(&bad)
		if samePausedRecovery(original, bad, "rs0", now) {
			t.Fatal("changed recovery accepted")
		}
	}
	if samePausedRecovery(original, observed, "rs0", now.Add(31*time.Second)) {
		t.Fatal("stale recovery accepted")
	}
}

func TestMaintenanceResumeHealthCannotOpenAcrossFenceWithoutCustody(t *testing.T) {
	root, journal := resumeJournalFixture(t)
	s := &maintenanceResumeSession{root: root, journal: journal}
	if d, err := s.openResumeDatabase(context.Background()); err == nil || d != nil {
		t.Fatal("unadmitted resume opened credentials")
	}
	if result, err := s.observeResumeHealth(context.Background()); err == nil || result.Schema != "" || !s.failed {
		t.Fatal("unadmitted resume observed health")
	}
	if len(journal.records) != 0 || noMaintenanceFence(root) {
		t.Fatal("failed health changed journal or fence")
	}
}

func TestMaintenanceResumeHealthKeepsOriginalBridgeIdentity(t *testing.T) {
	_, _, _, bridge := bridgeJournalFixture(t)
	prior := bridge.Input.Bridge
	current := prior
	current.ObservedAt = time.Now().UTC()
	current.Backup.ObservedAt = current.ObservedAt
	if !sameResumeBridge(prior, current) {
		t.Fatal("fresh original bridge refused")
	}
	for _, mutate := range []func(*hostmongo.PITRBridge){
		func(b *hostmongo.PITRBridge) { b.MetadataID = "foreign" },
		func(b *hostmongo.PITRBridge) { b.MetadataSHA256 = "foreign" },
		func(b *hostmongo.PITRBridge) { b.File = "foreign" },
		func(b *hostmongo.PITRBridge) { b.Start.Increment++ },
		func(b *hostmongo.PITRBridge) { b.End.Increment++ },
		func(b *hostmongo.PITRBridge) { b.Size++ },
		func(b *hostmongo.PITRBridge) { b.Found = false },
		func(b *hostmongo.PITRBridge) { b.Backup.MetadataSHA256 = "foreign" },
	} {
		bad := current
		mutate(&bad)
		if sameResumeBridge(prior, bad) {
			t.Fatal("changed recovery bridge accepted")
		}
	}
}

func TestResumedDatabaseIsAwaitedUntilReadyOrRefused(t *testing.T) {
	refused := errors.New("refused")
	for name, tt := range map[string]struct {
		readyAt, refusedAt, passes int
		ok                         bool
	}{"ready at once": {1, 0, 1, true}, "agent reports later": {3, 0, 3, true}, "refusal is final": {0, 2, 2, false}} {
		t.Run(name, func(t *testing.T) {
			passes := 0
			err := awaitResumedDatabase(context.Background(), time.Millisecond, func(context.Context) (bool, error) {
				passes++
				if passes == tt.refusedAt {
					return true, refused
				}
				return passes == tt.readyAt, nil
			})
			if (err == nil) != tt.ok || passes != tt.passes {
				t.Fatal("wrong wait", err, passes)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if awaitResumedDatabase(ctx, time.Millisecond, func(context.Context) (bool, error) { return false, nil }) == nil {
		t.Fatal("wait outlived its stage deadline")
	}
}
