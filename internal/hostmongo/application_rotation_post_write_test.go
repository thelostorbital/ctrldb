// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"testing"
	"time"
)

func TestApplicationRotationPostWriteEvidenceBindsBoundary(t *testing.T) {
	now := time.Date(2026, 9, 17, 1, 0, 0, 0, time.UTC)
	id := Identity{"example", "db.example.internal"}
	old := ApplicationUserState{User: "api-a", AuthDB: "admin", ObservedAt: now}
	next := ApplicationUserState{User: "api-b", AuthDB: "admin", ObservedAt: now}
	connections := ApplicationConnections{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS, User: old.User, AuthDB: "admin", StartedAt: now, ObservedAt: now}
	base := ApplicationRotationRetired{
		Intent: ApplicationRotationRetirementIntent{ReplicaSet: id.ReplicaSet, MemberDNS: id.MemberDNS, Old: old, New: next, StartedAt: now}, Old: old, New: next,
		PostWrite: ApplicationRotationPostWrite{OldConnections: connections, NewConnections: connections, Primary: PrimarySnapshot{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS + ":27017", ClusterTime: Timestamp{Seconds: uint32(now.Unix()), Increment: 2}, ObservedAt: now}},
	}
	base.PostWrite.NewConnections.User, base.PostWrite.NewConnections.Idle = next.User, 1
	for _, fault := range []string{"none", "allow-idle", "missing", "old-active", "old-idle", "new-unused", "negative", "overflow", "old-user", "new-user", "database", "replica", "node", "primary-node", "primary-replica", "zero-clock", "past-clock", "future-clock", "old-before-write", "new-before-old", "connections-before-users", "end-before-start", "next-before-old", "primary-before-connections", "future-observation", "expired", "timezone", "wrong-id", "invalid-user", "wrong-user-db"} {
		t.Run(fault, func(t *testing.T) {
			r, target, at := base, id, now
			allowIdle := fault == "allow-idle"
			p := &r.PostWrite
			switch fault {
			case "allow-idle", "new-unused":
				p.NewConnections.Idle = 0
			case "missing":
				r.PostWrite = ApplicationRotationPostWrite{}
			case "old-active":
				p.OldConnections.Active = 1
			case "old-idle":
				p.OldConnections.Idle = 1
			case "negative":
				p.NewConnections.Active = -1
			case "overflow":
				p.NewConnections.Active = 10000
			case "old-user":
				p.OldConnections.User = next.User
			case "new-user":
				p.NewConnections.User = old.User
			case "database":
				p.NewConnections.AuthDB = "application"
			case "replica":
				p.NewConnections.ReplicaSet = "foreign"
			case "node":
				p.NewConnections.Node = "foreign.example.internal"
			case "primary-node":
				p.Primary.Node = "foreign.example.internal:27017"
			case "primary-replica":
				p.Primary.ReplicaSet = "foreign"
			case "zero-clock":
				p.Primary.ClusterTime = Timestamp{}
			case "past-clock":
				p.Primary.ClusterTime.Seconds -= 31
			case "future-clock":
				p.Primary.ClusterTime.Seconds += 31
			case "old-before-write":
				r.Old.ObservedAt = now.Add(-time.Nanosecond)
			case "new-before-old":
				r.New.ObservedAt = now.Add(-time.Nanosecond)
			case "connections-before-users":
				p.OldConnections.StartedAt = now.Add(-time.Nanosecond)
			case "end-before-start":
				p.OldConnections.ObservedAt = now.Add(-time.Nanosecond)
			case "next-before-old":
				p.NewConnections.StartedAt = now.Add(-time.Nanosecond)
			case "primary-before-connections":
				p.Primary.ObservedAt = now.Add(-time.Nanosecond)
			case "future-observation":
				p.Primary.ObservedAt = now.Add(time.Nanosecond)
			case "expired":
				at = now.Add(30 * time.Second)
			case "timezone":
				p.Primary.ObservedAt = now.In(time.FixedZone("other", 3600))
			case "wrong-id":
				target.MemberDNS = "foreign.example.internal"
			case "invalid-user":
				r.Intent.Old.User, r.Old.User, p.OldConnections.User = "", "", ""
			case "wrong-user-db":
				r.Old.AuthDB = "application"
			}
			if r.PostWriteMatches(target, allowIdle, at) != (fault == "none" || fault == "allow-idle") {
				t.Fatal("post-write boundary accepted invalid evidence", fault)
			}
		})
	}
}
