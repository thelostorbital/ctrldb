// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errPrimaryObservation = errors.New("MongoDB primary unavailable or inconsistent")

// PrimarySnapshot describes only the current single-member primary observation.
// It does not certify PBM, backup protection, write durability or VM ownership.
// A failed observation returns no snapshot; callers must not reuse an earlier
// healthy value when publishing the next health sample.
type PrimarySnapshot struct {
	ReplicaSet  string    `json:"replicaSet"`
	Node        string    `json:"node"`
	ClusterTime Timestamp `json:"clusterTime"`
	ObservedAt  time.Time `json:"observedAt"`
}

// ObservePrimary uses the existing scoped PBM credentials and verified loopback
// TLS transport. It remains independent of the PBM agent registry so a stopped
// backup agent does not turn a responding MongoDB primary into an unknown one.
// Only the fixed hello command is sent; driver retries and diagnostics remain
// disabled. The runtime must separately verify its original host/input custody.
func ObservePrimary(ctx context.Context, id Identity, ca []byte, password host.Secret) (snapshot PrimarySnapshot, err error) {
	if ctx == nil || ctx.Err() != nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = PrimarySnapshot{}, errPrimaryObservation
		}
	}()
	return observePrimary(ctx, id, func(ctx context.Context) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), bson.D{{Key: "hello", Value: 1}})
	}, func() time.Time { return walltime.Now() })
}

func observePrimary(ctx context.Context, id Identity, read func(context.Context) (bson.Raw, error), clock func() time.Time) (PrimarySnapshot, error) {
	if ctx == nil || ctx.Err() != nil || !id.valid() || read == nil || clock == nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	raw, err := read(ctx)
	if err != nil || ctx.Err() != nil || verifyHello(raw, id) != nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	now := clock()
	if now.IsZero() || now.Location() != time.UTC {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	stamp, err := clusterClock(raw, now)
	if err != nil {
		return PrimarySnapshot{}, errPrimaryObservation
	}
	return PrimarySnapshot{id.ReplicaSet, id.MemberDNS + ":27017", stamp, now}, nil
}
