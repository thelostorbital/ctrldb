// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ApplicationRotationPostWrite records reads performed after the acknowledged
// majority update and both user readbacks. Primary.ClusterTime is a database
// time boundary for a later PITR check; it does not itself prove a new chunk.
type ApplicationRotationPostWrite struct {
	OldConnections ApplicationConnections `json:"oldConnections"`
	NewConnections ApplicationConnections `json:"newConnections"`
	Primary        PrimarySnapshot        `json:"primary"`
}

func observeApplicationRotationPostWrite(ctx context.Context, admin *mongo.Database, id Identity, old, next string) (ApplicationRotationPostWrite, error) {
	fail := func() (ApplicationRotationPostWrite, error) {
		return ApplicationRotationPostWrite{}, errApplicationAccess
	}
	previous, err := observeApplicationConnections(ctx, admin, id, old)
	if err != nil {
		return fail()
	}
	current, err := observeApplicationConnections(ctx, admin, id, next)
	if err != nil {
		return fail()
	}
	primary, err := observePrimary(ctx, id, func(ctx context.Context) (bson.Raw, error) {
		return pbmCommand(ctx, admin, bson.D{{Key: "hello", Value: 1}})
	}, func() time.Time { return walltime.Now() })
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	return ApplicationRotationPostWrite{previous, current, primary}, nil
}

// PostWriteMatches validates ordering, exact identities and post-write consumer
// state. Historical journal readers must pass the original recording time, not
// freshen these snapshots to their current time. It authenticates no input and
// supplies neither mutation authority nor PITR-byte verification.
func (r ApplicationRotationRetired) PostWriteMatches(id Identity, allowIdle bool, now time.Time) bool {
	i, p := r.Intent, r.PostWrite
	if !id.valid() || now.IsZero() || now.Location() != time.UTC || i.ReplicaSet != id.ReplicaSet || i.MemberDNS != id.MemberDNS || i.Old.User == i.New.User || !applicationUser.MatchString(i.Old.User) || !applicationUser.MatchString(i.New.User) || i.Old.AuthDB != "admin" || i.New.AuthDB != "admin" || r.Old.AuthDB != "admin" || r.New.AuthDB != "admin" || r.Old.User != i.Old.User || r.New.User != i.New.User || p.Primary.ReplicaSet != id.ReplicaSet || p.Primary.Node != id.MemberDNS+":27017" || p.Primary.ClusterTime.Seconds == 0 {
		return false
	}
	last := i.StartedAt
	for _, at := range []time.Time{last, r.Old.ObservedAt, r.New.ObservedAt, p.OldConnections.StartedAt, p.OldConnections.ObservedAt, p.NewConnections.StartedAt, p.NewConnections.ObservedAt, p.Primary.ObservedAt, now} {
		if at.IsZero() || at.Location() != time.UTC || at.Before(last) {
			return false
		}
		last = at
	}
	if !now.Before(p.OldConnections.StartedAt.Add(30*time.Second)) || int64(p.Primary.ClusterTime.Seconds) < p.Primary.ObservedAt.Unix()-30 || int64(p.Primary.ClusterTime.Seconds) > p.Primary.ObservedAt.Unix()+30 {
		return false
	}
	for index, c := range []ApplicationConnections{p.OldConnections, p.NewConnections} {
		user := i.Old.User
		if index == 1 {
			user = i.New.User
		}
		if c.ReplicaSet != id.ReplicaSet || c.Node != id.MemberDNS || c.User != user || c.AuthDB != "admin" || c.Active < 0 || c.Active > 10000 || c.Idle < 0 || c.Idle > 10000 || c.Active+c.Idle > 10000 {
			return false
		}
		if index == 0 && (c.Active != 0 || c.Idle != 0) || index == 1 && c.Active == 0 && c.Idle == 0 && !allowIdle {
			return false
		}
	}
	return true
}
