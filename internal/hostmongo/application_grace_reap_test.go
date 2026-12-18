// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type graceAuthorityFixture struct {
	observe    func(ApplicationConnections) error
	before     func(ApplicationGraceReapIntent) error
	revalidate func(ApplicationGraceReapIntent) error
	record     func(ApplicationGraceReaped) error
}

func (a *graceAuthorityFixture) ObserveApplicationGraceConnections(_ context.Context, c ApplicationConnections) error {
	return a.observe(c)
}
func (a *graceAuthorityFixture) BeforeApplicationGraceReap(_ context.Context, i ApplicationGraceReapIntent) error {
	return a.before(i)
}
func (a *graceAuthorityFixture) RevalidateApplicationGraceReap(_ context.Context, i ApplicationGraceReapIntent) error {
	return a.revalidate(i)
}
func (a *graceAuthorityFixture) RecordApplicationGraceReaped(_ context.Context, r ApplicationGraceReaped) error {
	return a.record(r)
}

func graceUserRow(p ApplicationGraceReap, locked bool, uuid byte) bson.D {
	row := rotationUserFixture(p.Old.User, locked, uuid)
	return replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: p.Old.User.OperationID}, {Key: "ctrldbRotation", Value: p.Old.RotationOperationID}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(p.Old.LockAfter)}})
}
func graceReapFixture(t *testing.T) ApplicationGraceReap {
	t.Helper()
	p := rotationRetirementFixture(t, "after-grace")
	d := ApplicationGraceReap{p.Users, ApplicationRetirementUser{p.Old, p.OperationID, time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)}, p.New, p.OldBefore, p.NewBefore}
	raw, err := bson.Marshal(userStateReply(graceUserRow(d, false, 1)))
	if err != nil {
		t.Fatal(err)
	}
	d.OldBefore, err = parseApplicationRetirementUser(raw, d.Old, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestApplicationGraceReapRejectsEarlyOrUnboundInput(t *testing.T) {
	for _, fault := range []string{"none", "at-deadline", "future", "same-uuid", "old-locked", "new-locked", "foreign-profile", "missing-inventory", "invalid-metadata", "stale"} {
		t.Run(fault, func(t *testing.T) {
			p := graceReapFixture(t)
			now := time.Now().UTC()
			switch fault {
			case "at-deadline":
				now = p.Old.LockAfter
			case "future":
				p.Old.LockAfter = now.Add(time.Hour).Truncate(time.Millisecond)
			case "same-uuid":
				p.NewBefore.UserID = p.OldBefore.UserID
			case "old-locked":
				p.OldBefore.State = "authorizationLocked"
			case "new-locked":
				p.NewBefore.State = "authorizationLocked"
			case "foreign-profile":
				p.New.Name = "other-b"
			case "missing-inventory":
				p.Users = nil
			case "invalid-metadata":
				p.Old.RotationOperationID = p.Old.User.OperationID
			case "stale":
				p.OldBefore.ObservedAt = now.Add(-time.Minute - time.Second)
			}
			if p.valid(now) != (fault == "none") {
				t.Fatal("invalid grace target", fault)
			}
		})
	}
}

func TestApplicationGraceReapSingleGuardedLock(t *testing.T) {
	for _, fault := range []string{"none", "recent-use", "history-write-failed", "before-refused", "revalidate-refused", "record-refused", "cancel-observe", "cancel-intent", "cancel-before-write", "cancel-after-write", "old-active", "old-idle", "old-after-intent", "old-after-inventory", "old-after-write", "root-active", "foreign-user", "admin-drift", "uuid-drift", "metadata-drift", "update-refused", "lost-ack", "write-concern", "old-still-active", "new-drift", "nil-authority", "future-deadline"} {
		t.Run(fault, func(t *testing.T) {
			p := graceReapFixture(t)
			now := time.Now().UTC()
			ca, err := host.NewAuthority(now, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			password, err := host.NewDatabasePassword()
			if err != nil {
				t.Fatal(err)
			}
			id := Identity{"example", "db.example.internal"}
			opts, err := clientOptions(id, ca.CertificatePEM(), password, now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var writes, reads, inventories atomic.Int32
			var intended, updated atomic.Bool
			beforeCount, validationCount, recordCount, observationCount, nonzeroCount := 0, 0, 0, 0, 0
			var intent ApplicationGraceReapIntent
			refused := errors.New("refused")
			a := &graceAuthorityFixture{
				observe: func(c ApplicationConnections) error {
					observationCount++
					if c.User != p.Old.User.Name || c.ReplicaSet != id.ReplicaSet || c.Node != id.MemberDNS {
						t.Error("foreign connection observation")
					}
					if c.Active != 0 || c.Idle != 0 {
						nonzeroCount++
					}
					if fault == "cancel-observe" {
						cancel()
					}
					if fault == "recent-use" || fault == "history-write-failed" {
						return refused
					}
					return nil
				},
				before: func(i ApplicationGraceReapIntent) error {
					beforeCount++
					intent = i
					intended.Store(true)
					if i.RotationOperationID != p.Old.RotationOperationID || i.LockAfter != p.Old.LockAfter || i.ConfigurationSHA256 == "" || !sameApplicationUserState(i.Old, p.OldBefore) || !sameApplicationUserState(i.New, p.NewBefore) || i.AdministrativeBoundary.InventorySHA256 == "" || observationCount == 0 {
						t.Error("wrong reap intent")
					}
					if fault == "cancel-intent" {
						cancel()
					}
					if fault == "before-refused" {
						return refused
					}
					return nil
				},
				revalidate: func(i ApplicationGraceReapIntent) error {
					validationCount++
					if i != intent {
						t.Error("changed intent")
					}
					if fault == "cancel-before-write" && validationCount == 2 || fault == "cancel-after-write" && updated.Load() {
						cancel()
					}
					if fault == "revalidate-refused" {
						return refused
					}
					return nil
				},
				record: func(r ApplicationGraceReaped) error {
					recordCount++
					if r.Intent != intent || r.Old.State != "authorizationLocked" || r.Old.UserID != intent.Old.UserID || !sameApplicationUserState(r.New, intent.New) {
						t.Error("wrong reap result")
					}
					if fault == "record-refused" {
						return refused
					}
					return nil
				},
			}
			failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private fixture detail"}}
			oldRow := func() bson.D {
				locked := updated.Load() && fault != "old-still-active"
				uuid := byte(1)
				if fault == "uuid-drift" && intended.Load() {
					uuid = 3
				}
				row := graceUserRow(p, locked, uuid)
				if fault == "metadata-drift" && intended.Load() {
					row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: p.Old.User.OperationID}})
				}
				return row
			}
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "usersInfo":
					reads.Add(1)
					if boolean(command.Lookup("usersInfo", "forAllDBs"), true) {
						inventories.Add(1)
						rows := []bson.D{adminBoundaryUser("rootAdmin", 10), adminBoundaryUser("pbmUser", 11), oldRow(), rotationUserFixture(p.New, false, 2)}
						if fault == "foreign-user" {
							rows = append(rows, adminBoundaryUser("foreign", 12))
						}
						return adminBoundaryInventory(rows...), true
					}
					user := command.Lookup("usersInfo", "user").StringValue()
					if user == "rootAdmin" || user == "pbmUser" {
						uuid := byte(10)
						if user == "pbmUser" {
							uuid = 11
						}
						row := adminBoundaryUser(user, uuid)
						if fault == "admin-drift" && intended.Load() {
							row = replaceUserField(row, "inheritedRoles", bson.A{})
						}
						return userStateReply(row), true
					}
					if user == p.Old.User.Name {
						return userStateReply(oldRow()), true
					}
					if user == p.New.Name {
						return userStateReply(rotationUserFixture(p.New, fault == "new-drift" && updated.Load(), 2)), true
					}
					t.Error("foreign user read")
					return failure, true
				case "rolesInfo":
					return bson.D{{Key: "ok", Value: 1}, {Key: "roles", Value: bson.A{adminBoundaryRole()}}}, true
				case "aggregate":
					rows := bson.A{}
					if fault == "old-active" || fault == "old-idle" || fault == "old-after-intent" && intended.Load() || fault == "old-after-inventory" && inventories.Load() >= 4 || fault == "old-after-write" && updated.Load() {
						rows = append(rows, connectionRow(12, fault == "old-active", effectiveUser(p.Old.User.Name, "admin")))
					}
					if fault == "root-active" {
						rows = append(rows, connectionRow(13, true, effectiveUser("rootAdmin", "admin")))
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.$cmd.aggregate"}, {Key: "firstBatch", Value: rows}}}}, true
				case "updateUser":
					writes.Add(1)
					if !intended.Load() || !textIs(command.Lookup("updateUser"), p.Old.User.Name) || !textIs(command.Lookup("$db"), "admin") || !emptyApplicationArray(command.Lookup("roles")) || !textIs(command.Lookup("writeConcern", "w"), "majority") || !integer(command.Lookup("writeConcern", "wtimeout"), 5000) {
						t.Error("wrong lock command")
					}
					for _, field := range []string{"pwd", "customData", "mechanisms", "authenticationRestrictions"} {
						if _, err := command.LookupErr(field); err == nil {
							t.Error("unexpected mutation", field)
						}
					}
					if fault == "update-refused" {
						return failure, true
					}
					updated.Store(true)
					if fault == "lost-ack" {
						return nil, true
					}
					if fault == "write-concern" {
						return bson.D{{Key: "ok", Value: 1}, {Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}, {Key: "errmsg", Value: "uncertain"}}}}, true
					}
					return bson.D{{Key: "ok", Value: 1}}, true
				case "hello", "ismaster", "isMaster", "endSessions":
					return nil, false
				default:
					t.Error("unexpected command", name)
					return failure, true
				}
			}}
			opts.Auth, opts.TLSConfig, opts.Dialer = nil, nil, fixture
			client, err := mongo.Connect(opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := client.Disconnect(ctx); err != nil {
					t.Error(err)
				}
				fixture.work.Wait()
			})
			input := p
			var permit ApplicationGraceReapAuthority = a
			if fault == "nil-authority" {
				permit = nil
			}
			if fault == "future-deadline" {
				input.Old.LockAfter = time.Now().UTC().Truncate(time.Millisecond).Add(time.Hour)
			}
			result, err := reapApplicationGrace(ctx, client.Database("admin"), id, input, permit)
			if fault == "none" {
				if err != nil || result.Old.State != "authorizationLocked" || recordCount != 1 {
					t.Fatal("reap failed", err)
				}
			} else if !errors.Is(err, errApplicationAccess) || result != (ApplicationGraceReaped{}) {
				t.Fatal("unsafe success", fault, err)
			}
			want := int32(0)
			switch fault {
			case "none", "record-refused", "cancel-after-write", "old-after-write", "update-refused", "lost-ack", "write-concern", "old-still-active", "new-drift":
				want = 1
			}
			if writes.Load() != want || want == 1 && (beforeCount != 1 || validationCount < 2) {
				t.Fatal("unguarded write or retry", writes.Load(), beforeCount, validationCount)
			}
			if fault == "nil-authority" || fault == "future-deadline" {
				if reads.Load() != 0 || observationCount != 0 || beforeCount != 0 {
					t.Fatal("invalid input reached database")
				}
			}
			switch fault {
			case "old-active", "old-idle", "old-after-intent", "old-after-inventory", "old-after-write":
				if nonzeroCount == 0 {
					t.Fatal("old use not sent to durable history")
				}
			}
			if fault == "none" || fault == "lost-ack" {
				if _, err := reapApplicationGrace(ctx, client.Database("admin"), id, p, a); err == nil || writes.Load() != 1 {
					t.Fatal("reap retried")
				}
			}
		})
	}
}
