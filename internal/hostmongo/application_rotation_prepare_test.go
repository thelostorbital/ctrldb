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

type prepareAuthorityFixture struct {
	before     func(ApplicationRotationPrepareIntent) error
	revalidate func(ApplicationRotationPrepareIntent) error
	record     func(ApplicationRotationPrepared) error
}

func (a *prepareAuthorityFixture) BeforeApplicationRotationPrepare(_ context.Context, i ApplicationRotationPrepareIntent) error {
	return a.before(i)
}
func (a *prepareAuthorityFixture) RevalidateApplicationRotationPrepare(_ context.Context, i ApplicationRotationPrepareIntent) error {
	return a.revalidate(i)
}
func (a *prepareAuthorityFixture) RecordApplicationRotationPrepared(_ context.Context, r ApplicationRotationPrepared) error {
	return a.record(r)
}

func rotationUserFixture(user ApplicationUser, locked bool, uuid byte) bson.D {
	return replaceUserField(userStateFixture(user, locked), "userId", bson.Binary{Subtype: 4, Data: []byte{uuid, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}})
}
func rotationPreparationFixture(t *testing.T) ApplicationRotationPreparation {
	t.Helper()
	active := ApplicationUser{Name: "example-a", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-original"}
	standby := ApplicationUser{Name: "example-b", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-original"}
	read := func(user ApplicationUser, locked bool, uuid byte) ApplicationUserState {
		raw, err := bson.Marshal(userStateReply(rotationUserFixture(user, locked, uuid)))
		if err != nil {
			t.Fatal(err)
		}
		state, err := parseApplicationUserState(raw, user, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	return ApplicationRotationPreparation{"op-rotate", []ApplicationUser{active, standby}, active, standby, read(active, false, 1), read(standby, true, 2)}
}

func TestRotationPreparationRejectsInvalidPair(t *testing.T) {
	for name, edit := range map[string]func(*ApplicationRotationPreparation){
		"no-operation":        func(p *ApplicationRotationPreparation) { p.OperationID = "" },
		"ambiguous-operation": func(p *ApplicationRotationPreparation) { p.OperationID = "op example" },
		"same-slot":           func(p *ApplicationRotationPreparation) { p.Standby = p.Active },
		"another-profile":     func(p *ApplicationRotationPreparation) { p.Standby.Name = "other-b"; p.StandbyBefore.User = "other-b" },
		"role-drift":          func(p *ApplicationRotationPreparation) { p.Standby.Role = "read" },
		"scope-drift":         func(p *ApplicationRotationPreparation) { p.Standby.Databases = []string{"other"} },
		"stale": func(p *ApplicationRotationPreparation) {
			p.ActiveBefore.ObservedAt = time.Now().UTC().Add(-61 * time.Second)
		},
		"future": func(p *ApplicationRotationPreparation) {
			p.StandbyBefore.ObservedAt = time.Now().UTC().Add(time.Minute)
		},
		"same-uuid":      func(p *ApplicationRotationPreparation) { p.StandbyBefore.UserID = p.ActiveBefore.UserID },
		"active-standby": func(p *ApplicationRotationPreparation) { p.StandbyBefore.State = "active" },
		"absent-standby": func(p *ApplicationRotationPreparation) { p.StandbyBefore.State = "absent" },
		"owner-drift":    func(p *ApplicationRotationPreparation) { p.StandbyBefore.OperationID = "op-other" },
		"uppercase-digest": func(p *ApplicationRotationPreparation) {
			p.StandbyBefore.DocumentSHA256 = "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFAB"
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := rotationPreparationFixture(t)
			edit(&p)
			if p.valid(time.Now().UTC()) {
				t.Fatal("invalid pair accepted")
			}
		})
	}
}

func TestRotationPreparationSingleGuardedMutation(t *testing.T) {
	scenarios := []string{"success", "before-refused", "revalidation-refused", "authority-lost-after-update", "cancel-after-update", "ownership-drift", "uuid-drift", "standby-in-use", "standby-used-after-intent", "update-refused", "lost-ack", "write-concern", "after-locked", "after-replaced", "active-drift-after", "record-refused", "cancel-after-intent", "stale-plan", "nil-authority", "root-session", "unexpected-user", "admin-drift-after-intent", "cancel-before-update"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			desired := rotationPreparationFixture(t)
			now := time.Now().UTC()
			ca, err := host.NewAuthority(now, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			credential, err := host.NewDatabasePassword()
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := host.NewDatabasePassword()
			if err != nil {
				t.Fatal(err)
			}
			id := Identity{"example", "db.example.internal"}
			opts, err := clientOptions(id, ca.CertificatePEM(), credential, now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var writes, queries, connectionQueries atomic.Int32
			var updated, intentRecorded atomic.Bool
			beforeCount, validationCount, recordCount := 0, 0, 0
			var recordedIntent ApplicationRotationPrepareIntent
			authority := &prepareAuthorityFixture{
				before: func(intent ApplicationRotationPrepareIntent) error {
					beforeCount++
					intentRecorded.Store(true)
					recordedIntent = intent
					if intent.AdministrativeBoundary.InventorySHA256 == "" || intent.AdministrativeBoundary.OperationID != desired.Active.OperationID || intent.AdministrativeBoundary.ObservedAt.After(intent.StartedAt) || !intent.StartedAt.Before(intent.AdministrativeBoundary.ValidUntil) {
						t.Error("missing administrative boundary in durable intent")
					}
					if beforeCount != 1 || intent.OperationID != desired.OperationID || !sameApplicationUserState(intent.Active, desired.ActiveBefore) || !sameApplicationUserState(intent.Standby, desired.StandbyBefore) {
						t.Error("wrong durable intent")
					}
					input, _ := json.Marshal(desired)
					sum := sha256.Sum256(input)
					secret := replacement.CopyBytes()
					credentialSum := sha256.Sum256(secret)
					clear(secret)
					if intent.ConfigurationSHA256 != hex.EncodeToString(sum[:]) || intent.CredentialSHA256 != hex.EncodeToString(credentialSum[:]) || intent.ReplicaSet != id.ReplicaSet || intent.MemberDNS != id.MemberDNS || intent.StartedAt.IsZero() {
						t.Error("intent does not bind configuration and credential")
					}
					if scenario == "cancel-after-intent" {
						cancel()
					}
					if scenario == "before-refused" {
						return errors.New("refused")
					}
					return nil
				},
				revalidate: func(intent ApplicationRotationPrepareIntent) error {
					validationCount++
					if scenario == "cancel-before-update" && validationCount == 2 {
						cancel()
					}
					if intent != recordedIntent {
						t.Error("intent changed")
					}
					if scenario == "cancel-after-update" && validationCount == 3 {
						cancel()
					}
					if scenario == "revalidation-refused" || scenario == "authority-lost-after-update" && validationCount == 3 {
						return errors.New("lost authority")
					}
					return nil
				},
				record: func(result ApplicationRotationPrepared) error {
					recordCount++
					if result.Intent != recordedIntent || result.Standby.State != "active" || result.Standby.UserID != desired.StandbyBefore.UserID {
						t.Error("wrong recorded result")
					}
					if scenario == "record-refused" {
						return errors.New("record failed")
					}
					return nil
				},
			}
			failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private fixture error"}}
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "usersInfo":
					if boolean(command.Lookup("usersInfo", "forAllDBs"), true) {
						rows := []bson.D{adminBoundaryUser("rootAdmin", 10), adminBoundaryUser("pbmUser", 11), rotationUserFixture(desired.Active, false, 1), rotationUserFixture(desired.Standby, !updated.Load(), 2)}
						if scenario == "unexpected-user" {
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
						if scenario == "admin-drift-after-intent" && intentRecorded.Load() {
							row = replaceUserField(row, "inheritedRoles", bson.A{})
						}
						return userStateReply(row), true
					}
					queries.Add(1)
					if user == desired.Active.Name {
						row := rotationUserFixture(desired.Active, false, 1)
						if scenario == "ownership-drift" && intentRecorded.Load() || scenario == "active-drift-after" && updated.Load() {
							row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: "op-other"}})
						}
						return userStateReply(row), true
					}
					if user != desired.Standby.Name {
						t.Error("unexpected user read")
						return failure, true
					}
					locked := !updated.Load()
					uuid := byte(2)
					if scenario == "after-locked" {
						locked = true
					}
					if scenario == "uuid-drift" && intentRecorded.Load() || scenario == "after-replaced" && updated.Load() {
						uuid = 3
					}
					return userStateReply(rotationUserFixture(desired.Standby, locked, uuid)), true
				case "rolesInfo":
					return bson.D{{Key: "ok", Value: 1}, {Key: "roles", Value: bson.A{adminBoundaryRole()}}}, true
				case "aggregate":
					count := connectionQueries.Add(1)
					rows := bson.A{}
					if scenario == "root-session" {
						rows = append(rows, connectionRow(12, false, effectiveUser("rootAdmin", "admin")))
					}
					if scenario == "standby-in-use" || scenario == "standby-used-after-intent" && count >= 2 {
						rows = append(rows, connectionRow(11, false, effectiveUser(desired.Standby.Name, "admin")))
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.$cmd.aggregate"}, {Key: "firstBatch", Value: rows}}}}, true
				case "updateUser":
					writes.Add(1)
					if !textIs(command.Lookup("$db"), "admin") || !textIs(command.Lookup("updateUser"), desired.Standby.Name) || !textIs(command.Lookup("writeConcern", "w"), "majority") || !integer(command.Lookup("writeConcern", "wtimeout"), 5000) {
						t.Error("wrong mutation scope or write concern")
					}
					secret := replacement.CopyBytes()
					same := textIs(command.Lookup("pwd"), string(secret))
					clear(secret)
					if !same {
						t.Error("wrong replacement credential")
					}
					roles, _ := command.Lookup("roles").Array().Values()
					if !applicationRolesMatch(roles, desired.Standby) {
						t.Error("wrong roles")
					}
					mechanisms, _ := command.Lookup("mechanisms").Array().Values()
					if len(mechanisms) != 1 || !textIs(mechanisms[0], "SCRAM-SHA-256") || !emptyApplicationArray(command.Lookup("authenticationRestrictions")) {
						t.Error("wrong authentication settings")
					}
					if _, err := command.LookupErr("customData"); err == nil {
						t.Error("ownership metadata must remain untouched")
					}
					if scenario == "update-refused" {
						return failure, true
					}
					updated.Store(true)
					if scenario == "lost-ack" {
						return nil, true
					}
					if scenario == "write-concern" {
						return bson.D{{Key: "ok", Value: 1}, {Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}, {Key: "errmsg", Value: "unconfirmed"}}}}, true
					}
					return bson.D{{Key: "ok", Value: 1}}, true
				case "isMaster", "ismaster", "hello", "endSessions":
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
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := client.Disconnect(ctx); err != nil {
					t.Error(err)
				}
				fixture.work.Wait()
			}()
			input := desired
			if scenario == "stale-plan" {
				input.ActiveBefore.ObservedAt = now.Add(-61 * time.Second)
			}
			var admission ApplicationRotationPrepareAuthority = authority
			if scenario == "nil-authority" {
				admission = nil
			}
			got, err := prepareApplicationRotation(ctx, client.Database("admin"), id, input, replacement, admission)
			if scenario == "success" {
				if err != nil || got.Standby.State != "active" || recordCount != 1 {
					t.Fatal("rotation preparation failed", err)
				}
			} else if !errors.Is(err, errApplicationAccess) || got != (ApplicationRotationPrepared{}) {
				t.Fatal("unsafe success or partial result", err)
			}
			expectedWrites := int32(0)
			switch scenario {
			case "success", "authority-lost-after-update", "cancel-after-update", "update-refused", "lost-ack", "write-concern", "after-locked", "after-replaced", "active-drift-after", "record-refused":
				expectedWrites = 1
			}
			if writes.Load() != expectedWrites {
				t.Fatal("unsafe mutation or retry", writes.Load())
			}
			if expectedWrites == 1 && (beforeCount != 1 || validationCount < 1) {
				t.Fatal("mutation lacked recorded/revalidated intent")
			}
			if scenario == "stale-plan" || scenario == "nil-authority" {
				if queries.Load() != 0 || connectionQueries.Load() != 0 || beforeCount != 0 {
					t.Fatal("invalid admission reached provider")
				}
			}
			if scenario == "success" || scenario == "lost-ack" {
				if _, err := prepareApplicationRotation(ctx, client.Database("admin"), id, desired, replacement, authority); err == nil || writes.Load() != 1 {
					t.Fatal("acknowledged or ambiguous mutation retried")
				}
			}
		})
	}
}
