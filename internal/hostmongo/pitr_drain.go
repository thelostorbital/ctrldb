// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// PBMPITRDrainObservation is a read-only configuration/lock/index observation.
// It does not certify stored bytes, authorize a process stop, or release a
// maintenance claim. The owner must independently verify the indexed bytes
// and keep scheduled automation excluded throughout its remaining operation.
type PBMPITRDrainObservation struct {
	Paused     PBMPITRMaintenanceState `json:"paused"`
	Window     PITRWindow              `json:"window"`
	ObservedAt time.Time               `json:"observedAt"`
}

// ObservePBMPITRDrain requires the exact acknowledged paused configuration and
// empty operation-lock collections on both sides of the original backup's
// contiguous index. Stale locks are refused and nothing is cleaned up. The
// complete read-only observation repeats every pbmPITRDrainInterval until it
// passes or the caller's stage deadline: after the pause, PBM needs tens of
// seconds to notice it, upload the final chunk and release its lock (a single
// immediate read would always refuse at live speed).
func ObservePBMPITRDrain(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, paused PBMPITRMaintenanceState, backup BackupIdentity) (out PBMPITRDrainObservation, err error) {
	if ctx == nil || ctx.Err() != nil || paused.Enabled || !backup.valid() {
		return out, errStorageObservation
	}
	if _, err := maintenancePBMProjection(desired, false); err != nil {
		return out, errStorageObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return out, errStorageObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return out, errStorageObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			out, err = PBMPITRDrainObservation{}, errStorageObservation
		}
	}()
	return awaitPBMPITRDrain(ctx, pbmPITRDrainInterval, func(ctx context.Context) (PBMPITRDrainObservation, error) {
		return observePBMPITRDrain(ctx, id, desired, paused, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
			return pbmCommand(ctx, client.Database("admin"), c)
		})
	})
}

const pbmPITRDrainInterval = 5 * time.Second

// awaitPBMPITRDrain repeats one complete read-only observation until it passes.
// Each pass is judged alone; nothing carries over from a refused pass.
func awaitPBMPITRDrain(ctx context.Context, interval time.Duration, observe func(context.Context) (PBMPITRDrainObservation, error)) (PBMPITRDrainObservation, error) {
	for {
		if ctx.Err() != nil {
			return PBMPITRDrainObservation{}, errStorageObservation
		}
		if observed, err := observe(ctx); err == nil && ctx.Err() == nil {
			return observed, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return PBMPITRDrainObservation{}, errStorageObservation
		case <-timer.C:
		}
	}
}

func observePBMPITRDrain(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, paused PBMPITRMaintenanceState, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (PBMPITRDrainObservation, error) {
	fail := func() (PBMPITRDrainObservation, error) { return PBMPITRDrainObservation{}, errStorageObservation }
	if ctx == nil || ctx.Err() != nil || !id.valid() || paused.Enabled || !backup.valid() || command == nil {
		return fail()
	}
	expected, err := maintenancePBMProjection(desired, false)
	if err != nil {
		return fail()
	}
	var clock Timestamp
	checked := func(ctx context.Context, c bson.D) (bson.Raw, error) {
		if ctx.Err() != nil {
			return nil, errStorageObservation
		}
		raw, err := command(ctx, c)
		if err != nil || ctx.Err() != nil {
			return nil, errStorageObservation
		}
		if c[0].Key == "hello" {
			next, e := clusterClock(raw, walltime.Now())
			if e != nil || verifyHello(raw, id) != nil || clock.after(next) {
				return nil, errStorageObservation
			}
			clock = next
		}
		return raw, nil
	}
	observe := func() (PBMStorageSnapshot, error) {
		indexes, err := checked(ctx, pbmStorageIndexesCommand())
		if err != nil || verifyPBMStorageIndexes(indexes) != nil {
			return PBMStorageSnapshot{}, errStorageObservation
		}
		found, err := checked(ctx, pbmStorageFindCommand())
		if err != nil {
			return PBMStorageSnapshot{}, errStorageObservation
		}
		hello, err := checked(ctx, bson.D{{Key: "hello", Value: 1}})
		if err != nil {
			return PBMStorageSnapshot{}, errStorageObservation
		}
		state, err := parsePBMStorageExpected(found, hello, id, desired, expected, walltime.Now())
		prior := paused.Storage
		if err != nil || state.ConfigID != prior.ConfigID || state.DocumentSHA256 != prior.DocumentSHA256 || state.ConfigurationSHA256 != prior.ConfigurationSHA256 || state.ManifestSHA256 != prior.ManifestSHA256 || state.Epoch != prior.Epoch {
			return PBMStorageSnapshot{}, errStorageObservation
		}
		indexes, err = checked(ctx, pbmStorageIndexesCommand())
		if err != nil || verifyPBMStorageIndexes(indexes) != nil {
			return PBMStorageSnapshot{}, errStorageObservation
		}
		return state, nil
	}
	locksEmpty := func() bool {
		for _, collection := range []string{"pbmLock", "pbmLockOp"} {
			found, err := checked(ctx, bson.D{{Key: "find", Value: collection}, {Key: "filter", Value: bson.D{}}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(1)}, {Key: "batchSize", Value: int32(1)}, {Key: "singleBatch", Value: true}})
			if err != nil || !emptyPBMMaintenanceLocks(found, collection) {
				return false
			}
		}
		return true
	}
	before, err := observe()
	if err != nil || !locksEmpty() {
		return fail()
	}
	window, err := observePBMPITRWindow(ctx, id, desired, backup, checked)
	if err != nil || paused.Storage.Epoch.after(window.End) || before.ClusterTime.after(window.ClusterTime) || !locksEmpty() {
		return fail()
	}
	after, err := observe()
	now := walltime.Now()
	if err != nil || ctx.Err() != nil || window.ClusterTime.after(after.ClusterTime) || after.ObservedAt.Before(before.ObservedAt) || now.Before(after.ObservedAt) {
		return fail()
	}
	return PBMPITRDrainObservation{PBMPITRMaintenanceState{after, false}, window, now}, nil
}

func emptyPBMMaintenanceLocks(raw bson.Raw, collection string) bool {
	if collection != "pbmLock" && collection != "pbmLockOp" {
		return false
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return false
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin."+collection) {
		return false
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return false
	}
	items, err := batch.Values()
	return err == nil && len(items) == 0
}
