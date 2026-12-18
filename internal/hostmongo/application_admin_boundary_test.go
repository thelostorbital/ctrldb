// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func adminBoundaryUsers() []ApplicationUser {
	return []ApplicationUser{
		{Name: "example-a", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-original"},
		{Name: "example-b", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-original"},
	}
}

func adminBoundaryUser(name string, uuid byte) bson.D {
	roles := bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}}
	if name == "pbmUser" {
		roles = bson.A{}
		for _, n := range []string{"readWrite", "backup", "clusterMonitor", "restore", "pbmAnyAction"} {
			roles = append(roles, bson.D{{Key: "role", Value: n}, {Key: "db", Value: "admin"}})
		}
	}
	row := rotationUserFixture(adminBoundaryUsers()[0], false, uuid)
	for field, value := range map[string]any{"_id": "admin." + name, "user": name, "roles": roles, "inheritedRoles": roles, "inheritedPrivileges": bson.A{bson.D{{Key: "resource", Value: bson.D{{Key: "anyResource", Value: true}}}, {Key: "actions", Value: bson.A{"anyAction"}}}}, "authenticationRestrictions": bson.A{bson.D{{Key: "clientSource", Value: bson.A{"127.0.0.1/32"}}}}} {
		row = replaceUserField(row, field, value)
	}
	return row
}

func adminBoundaryRole() bson.D {
	privileges := bson.A{bson.D{{Key: "resource", Value: bson.D{{Key: "anyResource", Value: true}}}, {Key: "actions", Value: bson.A{"anyAction"}}}}
	return bson.D{{Key: "_id", Value: "admin.pbmAnyAction"}, {Key: "role", Value: "pbmAnyAction"}, {Key: "db", Value: "admin"}, {Key: "isBuiltin", Value: false}, {Key: "roles", Value: bson.A{}}, {Key: "inheritedRoles", Value: bson.A{}}, {Key: "privileges", Value: privileges}, {Key: "inheritedPrivileges", Value: privileges}, {Key: "authenticationRestrictions", Value: bson.A{}}, {Key: "inheritedAuthenticationRestrictions", Value: bson.A{}}}
}

func adminBoundaryInventory(rows ...bson.D) bson.D {
	users := bson.A{}
	for _, row := range rows {
		inventory := bson.D{}
		for _, field := range row {
			switch field.Key {
			case "_id", "userId", "user", "db", "roles", "mechanisms", "customData":
				inventory = append(inventory, field)
			}
		}
		users = append(users, inventory)
	}
	return bson.D{{Key: "ok", Value: 1}, {Key: "users", Value: users}}
}

func TestAdministrativeBoundaryRequiresCompleteStableInventory(t *testing.T) {
	for _, fault := range []string{"none", "reordered", "extra-user", "missing-user", "foreign-db", "duplicate-id", "unknown-field", "credentials-returned", "root-remote", "pbm-remote", "root-active", "root-idle", "root-role", "root-owner", "root-mechanism", "root-uuid", "pbm-role", "application-privileges", "changed-between-passes", "denied", "cancel", "invalid-input", "retirement-active", "retirement-locked", "retirement-deadline", "retirement-operation", "retirement-owner", "retirement-missing", "retirement-undeclared", "retirement-privileges", "retirement-changed", "retirement-foreign-scope", "retirement-duplicate", "retirement-root-active"} {
		t.Run(fault, func(t *testing.T) {
			users := adminBoundaryUsers()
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
			var passes, reads, writes atomic.Int32
			retirement := ApplicationRetirementUser{User: users[0], RotationOperationID: "op-rotation", LockAfter: now.Truncate(time.Millisecond).Add(-time.Hour)}
			var retirements []ApplicationRetirementUser
			if strings.HasPrefix(fault, "retirement-") && fault != "retirement-undeclared" {
				retirements = []ApplicationRetirementUser{retirement}
			}
			oldRow := func() bson.D {
				row := rotationUserFixture(users[0], fault == "retirement-locked", 1)
				if !strings.HasPrefix(fault, "retirement-") || fault == "retirement-missing" {
					return row
				}
				deadline, operation, owner := retirement.LockAfter, retirement.RotationOperationID, retirement.User.OperationID
				if fault == "retirement-deadline" || fault == "retirement-changed" && passes.Load() == 2 {
					deadline = deadline.Add(time.Millisecond)
				}
				if fault == "retirement-operation" {
					operation = "op-other"
				}
				if fault == "retirement-owner" {
					owner = "op-other"
				}
				row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: owner}, {Key: "ctrldbRotation", Value: operation}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(deadline)}})
				if fault == "retirement-privileges" {
					row = replaceUserField(row, "roles", bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}})
				}
				return row
			}
			failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private server detail"}}
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "usersInfo":
					reads.Add(1)
					if !boolean(command.Lookup("showCredentials"), false) {
						t.Error("credential hashes requested")
					}
					if fault == "denied" {
						return failure, true
					}
					if boolean(command.Lookup("usersInfo", "forAllDBs"), true) {
						pass := passes.Add(1)
						for _, key := range []string{"filter", "showPrivileges", "showAuthenticationRestrictions"} {
							if _, e := command.LookupErr(key); e == nil {
								t.Error("incomplete or unsupported all-users query")
							}
						}
						root, pbm := adminBoundaryUser("rootAdmin", 10), adminBoundaryUser("pbmUser", 11)
						a, b := oldRow(), rotationUserFixture(users[1], true, 2)
						if fault == "foreign-db" {
							root = replaceUserField(root, "db", "other")
						}
						if fault == "duplicate-id" {
							root = replaceUserField(root, "userId", bson.Binary{Subtype: 4, Data: []byte{11, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}})
						}
						rows := []bson.D{root, pbm, a, b}
						if fault == "extra-user" {
							rows = append(rows, adminBoundaryUser("foreign", 12))
						}
						if fault == "missing-user" {
							rows = rows[:3]
						}
						if fault == "reordered" && pass == 2 {
							rows = []bson.D{b, a, pbm, root}
						}
						reply := adminBoundaryInventory(rows...)
						if fault == "unknown-field" {
							reply = append(reply, bson.E{Key: "unexpected", Value: true})
						}
						return reply, true
					}
					user := command.Lookup("usersInfo", "user").StringValue()
					if !boolean(command.Lookup("showPrivileges"), true) || !boolean(command.Lookup("showAuthenticationRestrictions"), true) {
						t.Error("missing privilege/restriction read")
					}
					var row bson.D
					switch user {
					case "rootAdmin":
						row = adminBoundaryUser(user, 10)
						if fault == "root-remote" {
							row = replaceUserField(row, "authenticationRestrictions", bson.A{})
						}
						if fault == "root-role" {
							row = replaceUserField(row, "roles", bson.A{})
						}
						if fault == "root-owner" {
							row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: "foreign"}})
						}
						if fault == "root-mechanism" {
							row = replaceUserField(row, "mechanisms", bson.A{"SCRAM-SHA-1"})
						}
						if fault == "root-uuid" {
							row = adminBoundaryUser(user, 12)
						}
						if fault == "credentials-returned" {
							row = append(row, bson.E{Key: "credentials", Value: bson.D{{Key: "unexpected", Value: "private"}}})
						}
						if fault == "changed-between-passes" && passes.Load() == 2 {
							row = replaceUserField(row, "inheritedRoles", bson.A{})
						}
					case "pbmUser":
						row = adminBoundaryUser(user, 11)
						if fault == "pbm-remote" {
							row = replaceUserField(row, "authenticationRestrictions", bson.A{bson.D{{Key: "clientSource", Value: bson.A{"0.0.0.0/0"}}}})
						}
					case "example-a":
						row = oldRow()
						if fault == "application-privileges" {
							row = replaceUserField(row, "roles", bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}})
						}
					case "example-b":
						row = rotationUserFixture(users[1], true, 2)
					default:
						t.Error("unknown user read")
						return failure, true
					}
					return userStateReply(row), true
				case "rolesInfo":
					reads.Add(1)
					if !textIs(command.Lookup("rolesInfo", "role"), "pbmAnyAction") || !textIs(command.Lookup("rolesInfo", "db"), "admin") || !boolean(command.Lookup("showPrivileges"), true) || !boolean(command.Lookup("showAuthenticationRestrictions"), true) {
						t.Error("wrong role scope")
					}
					row := adminBoundaryRole()
					if fault == "pbm-role" {
						row = replaceUserField(row, "privileges", bson.A{})
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "roles", Value: bson.A{row}}}, true
				case "aggregate":
					reads.Add(1)
					rows := bson.A{connectionRow(1, false, effectiveUser("pbmUser", "admin")), connectionRow(2, true, effectiveUser("example-a", "admin"))}
					if fault == "root-idle" || fault == "root-active" || fault == "retirement-root-active" {
						rows = append(rows, connectionRow(3, fault != "root-idle", effectiveUser("rootAdmin", "admin")))
					}
					if fault == "cancel" {
						cancel()
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin.$cmd.aggregate"}, {Key: "firstBatch", Value: rows}}}}, true
				case "isMaster", "ismaster", "hello", "endSessions":
					return nil, false
				default:
					writes.Add(1)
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
			if fault == "invalid-input" {
				users[0].OperationID = "foreign"
			}
			if fault == "retirement-foreign-scope" {
				retirements[0].User.Databases = []string{"foreign"}
			}
			if fault == "retirement-duplicate" {
				retirements = append(retirements, retirements[0])
			}
			var result ApplicationAdministrativeBoundary
			if len(retirements) == 0 {
				result, err = observeApplicationAdministrativeBoundary(ctx, client.Database("admin"), id, "op-original", users)
			} else {
				result, err = observeApplicationBoundaryWithRetirements(ctx, client.Database("admin"), id, "op-original", users, retirements)
			}
			if fault == "none" || fault == "reordered" || fault == "retirement-active" || fault == "retirement-locked" {
				if err != nil || passes.Load() != 2 || result.InventorySHA256 == "" || result.OperationID != "op-original" || !result.ObservedAt.Before(result.ValidUntil) || result.ValidUntil.Sub(result.ObservedAt) != 30*time.Second {
					t.Fatal("valid boundary refused", err)
				}
			} else if !errors.Is(err, errApplicationAccess) || result != (ApplicationAdministrativeBoundary{}) {
				t.Fatal("unsafe inventory accepted", err)
			}
			if writes.Load() != 0 || (fault == "invalid-input" || fault == "retirement-foreign-scope" || fault == "retirement-duplicate") && reads.Load() != 0 {
				t.Fatal("read-only boundary issued effects")
			}
		})
	}
}
