// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func rotationRetireIntentFixture(t *testing.T) (*rotationRetireAuthority, hostmongo.ApplicationRotationRetirementIntent, time.Time) {
	t.Helper()
	prepare, before, now := rotationPrepareIntentFixture(t)
	d := prepare.state.desired
	d.StandbyBefore.State = "active"
	desired := hostmongo.ApplicationRotationRetirement{OperationID: d.OperationID, Users: d.Users, Old: d.Active, New: d.Standby, OldBefore: d.ActiveBefore, NewBefore: d.StandbyBefore, Mode: "lock-now"}
	raw, err := json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	p := &rotationRetirementState{started: prepare.state.started, desired: desired, configurationSHA256: maintenanceDigest(raw)}
	a := &rotationRetireAuthority{state: p, database: prepare.database}
	c := hostmongo.ApplicationConnections{ReplicaSet: before.ReplicaSet, Node: before.MemberDNS, User: desired.Old.Name, AuthDB: "admin", StartedAt: p.started, ObservedAt: now}
	i := hostmongo.ApplicationRotationRetirementIntent{OperationID: desired.OperationID, ConfigurationSHA256: p.configurationSHA256, ReplicaSet: before.ReplicaSet, MemberDNS: before.MemberDNS, Mode: "lock-now", LockAfter: now.Truncate(time.Millisecond), Old: desired.OldBefore, New: desired.NewBefore, OldConnections: c, NewConnections: c, AdministrativeBoundary: before.AdministrativeBoundary, StartedAt: now}
	i.NewConnections.User, i.NewConnections.Active = desired.New.Name, 1
	return a, i, now
}

func TestApplicationRotationRetirementNativeIntentBindings(t *testing.T) {
	a, base, now := rotationRetireIntentFixture(t)
	faults := map[string]func(*hostmongo.ApplicationRotationRetirementIntent){
		"none":      func(*hostmongo.ApplicationRotationRetirementIntent) {},
		"operation": func(i *hostmongo.ApplicationRotationRetirementIntent) { i.OperationID = "op-ffffffffffffffff" },
		"configuration": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.ConfigurationSHA256 = strings.Repeat("e", 64)
		},
		"node":         func(i *hostmongo.ApplicationRotationRetirementIntent) { i.MemberDNS = "foreign.internal" },
		"grace":        func(i *hostmongo.ApplicationRotationRetirementIntent) { i.Mode = "after-grace" },
		"deadline":     func(i *hostmongo.ApplicationRotationRetirementIntent) { i.LockAfter = i.LockAfter.Add(time.Hour) },
		"old-uuid":     func(i *hostmongo.ApplicationRotationRetirementIntent) { i.Old.UserID = strings.Repeat("e", 32) },
		"new-document": func(i *hostmongo.ApplicationRotationRetirementIntent) { i.New.DocumentSHA256 = strings.Repeat("e", 64) },
		"future":       func(i *hostmongo.ApplicationRotationRetirementIntent) { i.StartedAt = now.Add(time.Second) },
		"old-zone": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.Old.ObservedAt = i.Old.ObservedAt.In(time.FixedZone("offset", 3600))
		},
		"new-zone": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.New.ObservedAt = i.New.ObservedAt.In(time.FixedZone("offset", 3600))
		},
		"boundary-owner": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.AdministrativeBoundary.OperationID = "op-ffffffffffffffff"
		},
		"boundary-expired": func(i *hostmongo.ApplicationRotationRetirementIntent) { i.AdministrativeBoundary.ValidUntil = now },
		"boundary-extended": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.AdministrativeBoundary.ValidUntil = now.Add(time.Minute)
		},
		"boundary-hash": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
		},
		"old-active":      func(i *hostmongo.ApplicationRotationRetirementIntent) { i.OldConnections.Active = 1 },
		"old-idle":        func(i *hostmongo.ApplicationRotationRetirementIntent) { i.OldConnections.Idle = 1 },
		"new-absent":      func(i *hostmongo.ApplicationRotationRetirementIntent) { i.NewConnections.Active = 0 },
		"negative":        func(i *hostmongo.ApplicationRotationRetirementIntent) { i.NewConnections.Idle = -1 },
		"connection-node": func(i *hostmongo.ApplicationRotationRetirementIntent) { i.NewConnections.Node = "foreign.internal" },
		"connection-user": func(i *hostmongo.ApplicationRotationRetirementIntent) { i.OldConnections.User = i.NewConnections.User },
		"connection-before": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.OldConnections.StartedAt = a.state.started.Add(-time.Second)
		},
		"connection-after": func(i *hostmongo.ApplicationRotationRetirementIntent) {
			i.NewConnections.ObservedAt = now.Add(time.Second)
		},
	}
	for name, change := range faults {
		t.Run(name, func(t *testing.T) {
			i := base
			change(&i)
			if a.matchesIntent(i, now) != (name == "none") {
				t.Fatal("intent binding", name)
			}
		})
	}
	a.state.desired.AllowIdle = true
	base.NewConnections.Active = 0
	if !a.matchesIntent(base, now) {
		t.Fatal("reviewed idle exception refused")
	}
}

func TestApplicationRotationRetirementMissingCustodyCannotWrite(t *testing.T) {
	for _, fault := range []string{"missing-native", "cancelled", "grace"} {
		t.Run(fault, func(t *testing.T) {
			a, intent, _ := rotationRetireIntentFixture(t)
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &ApplicationRotationCustody{root: root, ctx: ctx, cancel: cancel, retirement: a.state}
			a.session = s
			if fault == "cancelled" {
				cancel()
			}
			if fault == "grace" {
				a.state.desired.Mode = "after-grace"
				a.state.desired.GraceHours = 24
			}
			if a.BeforeApplicationRotationRetirement(ctx, intent) == nil || a.RevalidateApplicationRotationRetirement(ctx, intent) == nil || a.RecordApplicationRotationRetired(ctx, hostmongo.ApplicationRotationRetired{Intent: intent}) == nil {
				t.Fatal("missing custody accepted")
			}
			if _, err := s.retireNow(ctx); err == nil || !s.failed {
				t.Fatal("missing custody did not consume session")
			}
			for _, name := range rotationRetirementNames {
				if _, err := root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refusal wrote journal", name, err)
				}
			}
		})
	}
	if _, err := (*ApplicationRotationCustody)(nil).retireNow(context.Background()); err == nil {
		t.Fatal("nil session")
	}
}

func TestApplicationRotationRetirementResultBindings(t *testing.T) {
	a, intent, now := rotationRetireIntentFixture(t)
	base := hostmongo.ApplicationRotationRetired{Intent: intent, Old: intent.Old, New: intent.New, PostWrite: rotationPostWriteFixture(intent, now)}
	base.Old.State = "authorizationLocked"
	base.Old.DocumentSHA256 = strings.Repeat("a", 64)
	base.Old.ObservedAt, base.New.ObservedAt = now, now
	for _, fault := range []string{"none", "still-active", "uuid", "owner", "hash", "old-future", "new-changed", "new-before"} {
		t.Run(fault, func(t *testing.T) {
			r := base
			switch fault {
			case "still-active":
				r.Old.State = "active"
			case "uuid":
				r.Old.UserID = strings.Repeat("e", 32)
			case "owner":
				r.Old.OperationID = "op-ffffffffffffffff"
			case "hash":
				r.Old.DocumentSHA256 = strings.Repeat("0", 64)
			case "old-future":
				r.Old.ObservedAt = now.Add(time.Second)
			case "new-changed":
				r.New.DocumentSHA256 = strings.Repeat("e", 64)
			case "new-before":
				r.New.ObservedAt = now.Add(-time.Nanosecond)
			}
			if rotationRetiredMatches(r, a.state.desired, now) != (fault == "none") {
				t.Fatal("result binding", fault)
			}
		})
	}
}
