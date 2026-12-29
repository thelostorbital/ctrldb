// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type retirementAuthorityFixture struct {
	before     func(ApplicationRotationRetirementIntent) error
	revalidate func(ApplicationRotationRetirementIntent) error
	record     func(ApplicationRotationRetired) error
}

func (a *retirementAuthorityFixture) BeforeApplicationRotationRetirement(_ context.Context, i ApplicationRotationRetirementIntent) error {
	return a.before(i)
}
func (a *retirementAuthorityFixture) RevalidateApplicationRotationRetirement(_ context.Context, i ApplicationRotationRetirementIntent) error {
	return a.revalidate(i)
}
func (a *retirementAuthorityFixture) RecordApplicationRotationRetired(_ context.Context, r ApplicationRotationRetired) error {
	return a.record(r)
}

func rotationRetirementFixture(t *testing.T, mode string) ApplicationRotationRetirement {
	t.Helper()
	p := rotationPreparationFixture(t)
	raw, _ := bson.Marshal(userStateReply(rotationUserFixture(p.Standby, false, 2)))
	next, err := parseApplicationUserState(raw, p.Standby, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	grace := 0
	if mode == "after-grace" {
		grace = 24
	}
	return ApplicationRotationRetirement{p.OperationID, p.Users, p.Active, p.Standby, p.ActiveBefore, next, mode, grace, false}
}

func TestRotationRetirementRejectsInvalidPolicyOrPair(t *testing.T) {
	for _, fault := range []string{"mode", "grace", "immediate-grace", "same-operation", "same-slot", "same-uuid", "foreign-profile", "old-locked", "new-locked", "missing-inventory", "foreign-owner", "stale", "future", "role-drift", "scope-drift"} {
		t.Run(fault, func(t *testing.T) {
			p := rotationRetirementFixture(t, "after-grace")
			switch fault {
			case "mode":
				p.Mode = "other"
			case "grace":
				p.GraceHours = 23
			case "immediate-grace":
				p.Mode = "lock-now"
			case "same-operation":
				p.OperationID = p.Old.OperationID
			case "same-slot":
				p.New = p.Old
			case "same-uuid":
				p.NewBefore.UserID = p.OldBefore.UserID
			case "foreign-profile":
				p.New.Name = "other-b"
			case "old-locked":
				p.OldBefore.State = "authorizationLocked"
			case "new-locked":
				p.NewBefore.State = "authorizationLocked"
			case "missing-inventory":
				p.Users = nil
			case "foreign-owner":
				p.New.OperationID = "op-other"
			case "stale":
				p.OldBefore.ObservedAt = time.Now().UTC().Add(-61 * time.Second)
			case "future":
				p.NewBefore.ObservedAt = time.Now().UTC().Add(time.Minute)
			case "role-drift":
				p.New.Role = "read"
			case "scope-drift":
				p.New.Databases = []string{"other"}
			}
			if p.valid(time.Now().UTC()) {
				t.Fatal("invalid retirement admitted")
			}
		})
	}
}

func TestRotationRetirementSingleGuardedWrite(t *testing.T) {
	for _, mode := range []string{"lock-now", "after-grace"} {
		for _, fault := range []string{"none", "allow-idle", "new-after-write", "post-primary-refused", "post-primary-clock", "post-primary-foreign", "post-primary-cancel", "before-refused", "revalidate-refused", "authority-after-write", "cancel-intent", "cancel-before-write", "cancel-after-write", "old-active", "old-idle", "old-after-intent", "old-after-inventory", "old-after-write", "no-new", "no-new-after-intent", "root-session", "foreign-user", "admin-drift", "owner-drift", "uuid-drift", "update-refused", "lost-ack", "write-concern", "wrong-deadline", "wrong-mode-after", "old-replaced", "new-drift", "record-refused", "nil-authority", "invalid-policy"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				desired := rotationRetirementFixture(t, mode)
				desired.AllowIdle = fault == "allow-idle"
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
				var updated, intended atomic.Bool
				var stored atomic.Value
				beforeCount, validationCount, recordCount := 0, 0, 0
				var intent ApplicationRotationRetirementIntent
				authority := &retirementAuthorityFixture{
					before: func(i ApplicationRotationRetirementIntent) error {
						beforeCount++
						intent = i
						stored.Store(i)
						intended.Store(true)
						raw, _ := json.Marshal(desired)
						sum := sha256.Sum256(raw)
						if beforeCount != 1 || i.OperationID != desired.OperationID || i.ConfigurationSHA256 != hex.EncodeToString(sum[:]) || i.Mode != mode || i.ReplicaSet != id.ReplicaSet || i.MemberDNS != id.MemberDNS || !sameApplicationUserState(i.Old, desired.OldBefore) || !sameApplicationUserState(i.New, desired.NewBefore) {
							t.Error("wrong durable intent")
						}
						if !i.LockAfter.Equal(i.StartedAt.Truncate(time.Millisecond).Add(time.Duration(desired.GraceHours)*time.Hour)) || i.OldConnections.Active+i.OldConnections.Idle != 0 || i.NewConnections.Active+i.NewConnections.Idle == 0 && !desired.AllowIdle || i.AdministrativeBoundary.InventorySHA256 == "" {
							t.Error("unbound deadline or convergence")
						}
						if fault == "cancel-intent" {
							cancel()
						}
						if fault == "before-refused" {
							return errors.New("refused")
						}
						return nil
					},
					revalidate: func(i ApplicationRotationRetirementIntent) error {
						validationCount++
						if i != intent {
							t.Error("intent changed")
						}
						if fault == "cancel-before-write" && validationCount == 2 || fault == "cancel-after-write" && updated.Load() {
							cancel()
						}
						if fault == "revalidate-refused" || fault == "authority-after-write" && updated.Load() {
							return errors.New("lost authority")
						}
						return nil
					},
					record: func(r ApplicationRotationRetired) error {
						recordCount++
						if r.Intent != intent || r.Old.UserID != desired.OldBefore.UserID || !sameApplicationUserState(r.New, desired.NewBefore) || !r.PostWriteMatches(id, desired.AllowIdle, time.Now().UTC()) {
							t.Error("wrong result")
						}
						if fault == "record-refused" {
							return errors.New("record failed")
						}
						return nil
					},
				}
				failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private fixture details"}}
				oldRow := func() bson.D {
					locked := updated.Load() && mode == "lock-now"
					if fault == "wrong-mode-after" && updated.Load() {
						locked = !locked
					}
					uuid := byte(1)
					if fault == "uuid-drift" && intended.Load() || fault == "old-replaced" && updated.Load() {
						uuid = 3
					}
					row := rotationUserFixture(desired.Old, locked, uuid)
					if updated.Load() {
						i := stored.Load().(ApplicationRotationRetirementIntent)
						deadline := i.LockAfter
						if fault == "wrong-deadline" {
							deadline = deadline.Add(time.Millisecond)
						}
						row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: desired.Old.OperationID}, {Key: "ctrldbRotation", Value: desired.OperationID}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(deadline)}})
					}
					if fault == "owner-drift" && intended.Load() {
						row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: "op-other"}})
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
							rows := []bson.D{adminBoundaryUser("rootAdmin", 10), adminBoundaryUser("pbmUser", 11), oldRow(), rotationUserFixture(desired.New, false, 2)}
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
						if user == desired.Old.Name {
							return userStateReply(oldRow()), true
						}
						if user == desired.New.Name {
							row := rotationUserFixture(desired.New, false, 2)
							if fault == "new-drift" && updated.Load() {
								row = rotationUserFixture(desired.New, true, 2)
							}
							return userStateReply(row), true
						}
						t.Error("foreign target")
						return failure, true
					case "rolesInfo":
						return bson.D{{Key: "ok", Value: 1}, {Key: "roles", Value: bson.A{adminBoundaryRole()}}}, true
					case "aggregate":
						rows := bson.A{}
						if fault != "no-new" && fault != "allow-idle" && (fault != "no-new-after-intent" || !intended.Load()) && (fault != "new-after-write" || !updated.Load()) {
							rows = append(rows, connectionRow(12, false, effectiveUser(desired.New.Name, "admin")))
						}
						if fault == "old-active" || fault == "old-idle" || fault == "old-after-intent" && intended.Load() || fault == "old-after-inventory" && inventories.Load() >= 4 || fault == "old-after-write" && updated.Load() {
							rows = append(rows, connectionRow(13, fault == "old-active", effectiveUser(desired.Old.Name, "admin")))
						}
						if fault == "root-session" {
							rows = append(rows, connectionRow(14, false, effectiveUser("rootAdmin", "admin")))
						}
						return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.$cmd.aggregate"}, {Key: "firstBatch", Value: rows}}}}, true
					case "updateUser":
						writes.Add(1)
						i := stored.Load().(ApplicationRotationRetirementIntent)
						if !intended.Load() || !textIs(command.Lookup("$db"), "admin") || !textIs(command.Lookup("updateUser"), desired.Old.Name) || !textIs(command.Lookup("writeConcern", "w"), "majority") || !integer(command.Lookup("writeConcern", "wtimeout"), 5000) || !textIs(command.Lookup("customData", "ctrldbOperation"), desired.Old.OperationID) || !textIs(command.Lookup("customData", "ctrldbRotation"), desired.OperationID) || command.Lookup("customData", "lockAfter").DateTime() != i.LockAfter.UnixMilli() {
							t.Error("wrong write scope or intent")
						}
						for _, field := range []string{"pwd", "mechanisms", "authenticationRestrictions"} {
							if _, err := command.LookupErr(field); err == nil {
								t.Error("unexpected credential/authentication change", field)
							}
						}
						if mode == "lock-now" {
							if !emptyApplicationArray(command.Lookup("roles")) {
								t.Error("old roles not removed")
							}
						} else if _, err := command.LookupErr("roles"); err == nil {
							t.Error("grace mode changed roles")
						}
						if fault == "update-refused" {
							return failure, true
						}
						updated.Store(true)
						if fault == "lost-ack" {
							return nil, true
						}
						if fault == "write-concern" {
							return bson.D{{Key: "ok", Value: 1}, {Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}, {Key: "errmsg", Value: "unconfirmed"}}}}, true
						}
						return bson.D{{Key: "ok", Value: 1}}, true
					case "hello":
						if !updated.Load() {
							return nil, false
						}
						_, hello, _, _ := heartbeatFixture()
						observed := time.Now().UTC()
						hello = setField(hello, "localTime", observed)
						stamp := bson.Timestamp{T: uint32(observed.Unix()), I: 2}
						switch fault {
						case "post-primary-refused":
							return failure, true
						case "post-primary-clock":
							stamp.T -= 60
						case "post-primary-foreign":
							hello = setField(hello, "me", "foreign.example.internal:27017")
						case "post-primary-cancel":
							cancel()
						}
						hello = setField(hello, "$clusterTime", bson.D{{Key: "clusterTime", Value: stamp}})
						return hello, true
					case "ismaster", "isMaster", "endSessions":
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
				var admission ApplicationRotationRetirementAuthority = authority
				input := desired
				if fault == "nil-authority" {
					admission = nil
				}
				if fault == "invalid-policy" {
					input.GraceHours = 99
				}
				got, err := retireApplicationRotation(ctx, client.Database("admin"), id, input, admission)
				success := fault == "none" || fault == "allow-idle"
				if success {
					want := "active"
					if mode == "lock-now" {
						want = "authorizationLocked"
					}
					if err != nil || got.Old.State != want || recordCount != 1 {
						t.Fatal("retirement failed", err)
					}
				} else if !errors.Is(err, errApplicationAccess) || got != (ApplicationRotationRetired{}) {
					t.Fatal("unsafe success or partial result", err)
				}
				wantWrites := int32(0)
				switch fault {
				case "none", "allow-idle", "new-after-write", "post-primary-refused", "post-primary-clock", "post-primary-foreign", "post-primary-cancel", "authority-after-write", "cancel-after-write", "old-after-write", "update-refused", "lost-ack", "write-concern", "wrong-deadline", "wrong-mode-after", "old-replaced", "new-drift", "record-refused":
					wantWrites = 1
				}
				if writes.Load() != wantWrites {
					t.Fatal("unsafe write or retry", writes.Load())
				}
				if wantWrites == 1 && (beforeCount != 1 || validationCount < 2) {
					t.Fatal("missing durable intent or revalidation")
				}
				if (fault == "nil-authority" || fault == "invalid-policy") && (reads.Load() != 0 || beforeCount != 0) {
					t.Fatal("invalid input reached database")
				}
				if success || fault == "lost-ack" {
					if _, err := retireApplicationRotation(ctx, client.Database("admin"), id, desired, authority); err == nil || writes.Load() != 1 {
						t.Fatal("acknowledged/ambiguous write retried")
					}
				}
			})
		}
	}
}
