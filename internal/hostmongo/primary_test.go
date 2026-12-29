// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"testing"
	"time"
)

func TestPrimaryObservationIsIndependentOfAgentRegistry(t *testing.T) {
	_, hello, id, now := heartbeatFixture()
	calls := 0
	got, err := observePrimary(context.Background(), id, func(context.Context) (bson.Raw, error) {
		calls++
		return rawBSON(t, hello), nil
	}, func() time.Time { return now })
	if err != nil || calls != 1 || got.ReplicaSet != id.ReplicaSet || got.Node != id.MemberDNS+":27017" || got.ClusterTime.Seconds != uint32(now.Unix()) || !got.ObservedAt.Equal(now) {
		t.Fatal("primary read required agent registry or lost identity", err)
	}
}

func TestPrimaryFailureCannotPublishStaleHealthySnapshot(t *testing.T) {
	for _, fault := range []string{"denied", "cancel before", "cancel during", "foreign member", "secondary", "readonly", "extra member", "duplicate", "unknown", "stale clock", "future clock", "zero clock", "local clock"} {
		t.Run(fault, func(t *testing.T) {
			_, hello, id, now := heartbeatFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "cancel before":
				cancel()
			case "foreign member":
				hello = setField(hello, "me", "other.example.internal:27017")
			case "secondary":
				hello = setField(hello, "isWritablePrimary", false)
			case "readonly":
				hello = setField(hello, "readOnly", true)
			case "extra member":
				hello = setField(hello, "hosts", bson.A{id.MemberDNS + ":27017", "other.example.internal:27017"})
			case "duplicate":
				hello = append(hello, bson.E{Key: "ok", Value: float64(1)})
			case "unknown":
				hello = append(hello, bson.E{Key: "unrecognized", Value: true})
			case "stale clock":
				now = now.Add(time.Minute)
			case "future clock":
				now = now.Add(-time.Minute)
			case "zero clock":
				now = time.Time{}
			case "local clock":
				now = now.In(time.FixedZone("other", 3600))
			}
			calls := 0
			got, err := observePrimary(ctx, id, func(context.Context) (bson.Raw, error) {
				calls++
				if fault == "cancel during" {
					cancel()
				}
				if fault == "denied" {
					return nil, errors.New("sensitive provider error")
				}
				return rawBSON(t, hello), nil
			}, func() time.Time { return now })
			if !errors.Is(err, errPrimaryObservation) || got != (PrimarySnapshot{}) {
				t.Fatal("failed read returned health or provider error", got, err)
			}
			if fault == "cancel before" && calls != 0 {
				t.Fatal("cancelled observation dispatched")
			}
			if calls > 1 {
				t.Fatal("observation retried")
			}
		})
	}
}

func TestPrimaryInvalidInputsFailBeforeConnecting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx, context.Background()} {
		got, err := ObservePrimary(c, Identity{}, nil, host.Secret{})
		if !errors.Is(err, errPrimaryObservation) || got != (PrimarySnapshot{}) {
			t.Fatal("invalid primary inputs accepted")
		}
	}
}
