// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func userStateFixture(user ApplicationUser, locked bool) bson.D {
	roles := bson.A{}
	privileges := bson.A{}
	actions := bson.A{"find", "changeStream", "collStats", "dbHash", "dbStats", "killCursors", "listCollections", "listIndexes", "listSearchIndexes", "planCacheRead"}
	if user.Role == "readWrite" {
		actions = append(actions, "cleanupStructuredEncryptionData", "compactStructuredEncryptionData", "convertToCapped", "createCollection", "createIndex", "createSearchIndexes", "dropCollection", "dropIndex", "dropSearchIndex", "insert", "remove", "renameCollectionSameDB", "update", "updateSearchIndex")
	}
	if !locked {
		for _, database := range user.Databases {
			roles = append(roles, bson.D{{Key: "role", Value: user.Role}, {Key: "db", Value: database}})
			for _, collection := range []string{"", "system.js"} {
				privileges = append(privileges, bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: database}, {Key: "collection", Value: collection}}}, {Key: "actions", Value: actions}})
			}
		}
	}
	return bson.D{{Key: "_id", Value: "admin." + user.Name}, {Key: "userId", Value: bson.Binary{Subtype: 4, Data: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}}, {Key: "user", Value: user.Name}, {Key: "db", Value: "admin"}, {Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}}, {Key: "customData", Value: bson.D{{Key: "ctrldbOperation", Value: user.OperationID}}}, {Key: "roles", Value: roles}, {Key: "inheritedRoles", Value: roles}, {Key: "inheritedPrivileges", Value: privileges}, {Key: "authenticationRestrictions", Value: bson.A{}}, {Key: "inheritedAuthenticationRestrictions", Value: bson.A{}}}
}
func replaceUserField(doc bson.D, key string, value any) bson.D {
	result := append(bson.D(nil), doc...)
	for i := range result {
		if result[i].Key == key {
			result[i].Value = value
			return result
		}
	}
	return append(result, bson.E{Key: key, Value: value})
}
func userStateReply(users ...bson.D) bson.D {
	values := bson.A{}
	for _, user := range users {
		values = append(values, user)
	}
	return bson.D{{Key: "ok", Value: 1}, {Key: "users", Value: values}}
}
func TestApplicationUserStateRejectsOwnershipAndPrivilegeDrift(t *testing.T) {
	expected := ApplicationUser{Name: "example-a", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-example"}
	good := userStateFixture(expected, false)
	mutations := map[string]bson.D{
		"wrong-user":             replaceUserField(good, "user", "other-a"),
		"wrong-db":               replaceUserField(good, "db", "other"),
		"wrong-id":               replaceUserField(good, "_id", "other.example-a"),
		"wrong-owner":            replaceUserField(good, "customData", bson.D{{Key: "ctrldbOperation", Value: "op-other"}}),
		"unknown-custom":         replaceUserField(good, "customData", bson.D{{Key: "ctrldbOperation", Value: expected.OperationID}, {Key: "other", Value: true}}),
		"credentials":            replaceUserField(good, "credentials", bson.D{{Key: "unexpected", Value: true}}),
		"sha1":                   replaceUserField(good, "mechanisms", bson.A{"SCRAM-SHA-1", "SCRAM-SHA-256"}),
		"not-uuid":               replaceUserField(good, "userId", bson.Binary{Subtype: 0, Data: make([]byte, 16)}),
		"zero-uuid":              replaceUserField(good, "userId", bson.Binary{Subtype: 4, Data: make([]byte, 16)}),
		"root":                   replaceUserField(good, "roles", bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}}),
		"wrong-role-db":          replaceUserField(good, "roles", bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: "other"}}}),
		"inherited-root":         replaceUserField(good, "inheritedRoles", bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}}),
		"restrictions":           replaceUserField(good, "authenticationRestrictions", bson.A{bson.D{{Key: "clientSource", Value: bson.A{"127.0.0.1"}}}}),
		"missing-restrictions":   replaceUserField(good, "authenticationRestrictions", nil),
		"inherited-restrictions": replaceUserField(good, "inheritedAuthenticationRestrictions", bson.A{bson.A{bson.D{{Key: "clientSource", Value: bson.A{"127.0.0.1"}}}}}),
		"missing-privileges":     replaceUserField(good, "inheritedPrivileges", bson.A{}),
		"unexpected-privileges":  replaceUserField(good, "inheritedPrivileges", bson.A{bson.D{{Key: "resource", Value: bson.D{{Key: "anyResource", Value: true}}}, {Key: "actions", Value: bson.A{"anyAction"}}}}),
		"locked-with-privileges": replaceUserField(good, "roles", bson.A{}),
		"duplicate-user-field":   append(append(bson.D(nil), good...), bson.E{Key: "user", Value: expected.Name}),
	}
	for name, user := range mutations {
		t.Run(name, func(t *testing.T) {
			raw, err := bson.Marshal(userStateReply(user))
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseApplicationUserState(raw, expected, time.Now().UTC())
			if !errors.Is(err, errApplicationAccess) || got != (ApplicationUserState{}) {
				t.Fatal("untrusted state accepted", got, err)
			}
		})
	}
	for _, role := range []string{"read", "readWrite"} {
		for _, state := range []string{"absent", "active", "authorizationLocked"} {
			t.Run(role+"/"+state, func(t *testing.T) {
				want := expected
				want.Role = role
				reply := userStateReply()
				if state != "absent" {
					reply = userStateReply(userStateFixture(want, state == "authorizationLocked"))
				}
				raw, err := bson.Marshal(reply)
				if err != nil {
					t.Fatal(err)
				}
				got, err := parseApplicationUserState(raw, want, time.Now().UTC())
				if err != nil || got.State != state || got.User != want.Name || got.OperationID != want.OperationID || got.AuthDB != "admin" || got.ObservedAt.IsZero() {
					t.Fatal("valid state refused", got, err)
				}
				if state != "absent" && (len(got.UserID) != 32 || len(got.DocumentSHA256) != 64) {
					t.Fatal("missing identity")
				}
			})
		}
	}
	for _, reply := range []bson.D{userStateReply(good, good), {{Key: "ok", Value: 1}}, {{Key: "ok", Value: 0}, {Key: "users", Value: bson.A{}}}} {
		raw, _ := bson.Marshal(reply)
		if _, err := parseApplicationUserState(raw, expected, time.Now().UTC()); err == nil {
			t.Fatal("incomplete response accepted")
		}
	}
}

func TestApplicationUserCreationRequiresOwnedReadback(t *testing.T) {
	testApplicationUserCreation(t, false)
}
func TestApplicationStandbyCreationRequiresLockedReadback(t *testing.T) {
	testApplicationUserCreation(t, true)
}
func testApplicationUserCreation(t *testing.T, locked bool) {
	for _, scenario := range []string{"success", "existing", "foreign-owner", "read-refused", "create-refused", "write-concern", "missing-after", "wrong-owner-after", "locked-after", "duplicate-databases", "cancel-before", "lost-ack"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now().UTC()
			ca, err := host.NewAuthority(now, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			password, err := host.NewDatabasePassword()
			if err != nil {
				t.Fatal(err)
			}
			opts, err := clientOptions(Identity{"example", "db.example.internal"}, ca.CertificatePEM(), password, now)
			if err != nil {
				t.Fatal(err)
			}
			expected := ApplicationUser{Name: "example-a", Role: "readWrite", Databases: []string{"example_app"}, OperationID: "op-example"}
			if locked {
				expected.Name = "example-b"
			}
			var reads, writes atomic.Int32
			failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private fixture details"}}
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "usersInfo":
					read := reads.Add(1)
					target := command.Lookup("usersInfo").Document()
					if !textIs(command.Lookup("$db"), "admin") || !textIs(target.Lookup("user"), expected.Name) || !textIs(target.Lookup("db"), "admin") || !boolean(command.Lookup("showCredentials"), false) || !boolean(command.Lookup("showCustomData"), true) || !boolean(command.Lookup("showAuthenticationRestrictions"), true) || !boolean(command.Lookup("showPrivileges"), true) {
						t.Error("unsafe observation query")
					}
					if scenario == "read-refused" {
						return failure, true
					}
					if read == 1 && scenario != "existing" && scenario != "foreign-owner" || read == 2 && scenario == "missing-after" {
						return userStateReply(), true
					}
					owned := expected
					if scenario == "foreign-owner" || scenario == "wrong-owner-after" {
						owned.OperationID = "op-other"
					}
					return userStateReply(userStateFixture(owned, locked != (scenario == "locked-after"))), true
				case "createUser":
					writes.Add(1)
					if !textIs(command.Lookup("createUser"), expected.Name) || !textIs(command.Lookup("$db"), "admin") || !textIs(command.Lookup("writeConcern", "w"), "majority") {
						t.Error("wrong creation scope or acknowledgement")
					}
					// The server refuses unknown write concern fields such as
					// journal: only w and wtimeout may be sent.
					if concern, err := command.Lookup("writeConcern").Document().Elements(); err != nil || len(concern) != 2 || concern[0].Key() != "w" || concern[1].Key() != "wtimeout" || !int32Is(concern[1].Value(), 5000) {
						t.Error("write concern carries fields the server refuses")
					}
					if locked && !emptyApplicationArray(command.Lookup("roles")) {
						t.Error("standby received roles")
					}
					if !locked {
						roles, _ := command.Lookup("roles").Array().Values()
						if !applicationRolesMatch(roles, expected) {
							t.Error("active roles changed")
						}
					}
					if !textIs(command.Lookup("customData", "ctrldbOperation"), expected.OperationID) {
						t.Error("missing original owner")
					}
					if scenario == "lost-ack" {
						return nil, true
					}
					if scenario == "create-refused" {
						return failure, true
					}
					if scenario == "write-concern" {
						return bson.D{{Key: "ok", Value: 1}, {Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}, {Key: "errmsg", Value: "private fixture details"}}}}, true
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			input := expected
			if scenario == "duplicate-databases" {
				input.Databases = []string{"example_app", "example_app"}
			}
			if scenario == "cancel-before" {
				cancel()
			}
			got, err := createApplicationUser(ctx, client.Database("admin"), input, password, locked)
			if scenario == "success" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, errApplicationAccess) || got != (ApplicationUserState{}) {
				t.Fatal("unsafe creation accepted", err)
			}
			if scenario != "success" {
				stage := ApplicationAccessStage(err)
				want := map[string]string{"read-refused": "observe-before", "existing": "present-before", "create-refused": "command", "missing-after": "state-after", "duplicate-databases": "unrecorded", "cancel-before": "unrecorded"}[scenario]
				if want != "" && stage != want || want == "" && (stage == "" || stage == "unrecorded") {
					t.Fatal("failure stage not named", scenario, stage)
				}
			}
			if scenario == "success" {
				raw, _ := bson.Marshal(userStateReply(userStateFixture(expected, locked)))
				want, parseErr := parseApplicationUserState(raw, expected, got.ObservedAt)
				if parseErr != nil || got != want || got.ObservedAt.Before(now) {
					t.Fatal("original user custody not returned")
				}
			}
			wantWrites := int32(1)
			wantReads := int32(2)
			switch scenario {
			case "existing", "foreign-owner", "read-refused":
				wantWrites, wantReads = 0, 1
			case "duplicate-databases", "cancel-before":
				wantWrites, wantReads = 0, 0
			case "create-refused", "write-concern", "lost-ack":
				wantReads = 1
			}
			if writes.Load() != wantWrites || reads.Load() != wantReads {
				t.Fatal("unexpected effects or retry", reads.Load(), writes.Load())
			}
		})
	}
}

func TestApplicationUserStateHashIgnoresSetAndFieldOrder(t *testing.T) {
	expected := ApplicationUser{Name: "example-a", Role: "readWrite", Databases: []string{"example_app", "example_jobs"}, OperationID: "op-example"}
	original := userStateFixture(expected, false)
	var reverse func(any) any
	reverse = func(value any) any {
		switch current := value.(type) {
		case bson.D:
			cloned := append(bson.D(nil), current...)
			for index := range cloned {
				cloned[index].Value = reverse(cloned[index].Value)
			}
			slices.Reverse(cloned)
			return cloned
		case bson.A:
			cloned := append(bson.A{}, current...)
			for index := range cloned {
				cloned[index] = reverse(cloned[index])
			}
			slices.Reverse(cloned)
			return cloned
		default:
			return value
		}
	}
	raw, err := bson.Marshal(userStateReply(original))
	if err != nil {
		t.Fatal(err)
	}
	first, err := parseApplicationUserState(raw, expected, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	reordered := reverse(original).(bson.D)
	raw, err = bson.Marshal(userStateReply(reordered))
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseApplicationUserState(raw, expected, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if first.DocumentSHA256 != second.DocumentSHA256 || !sameApplicationUserState(first, second) {
		t.Fatal("equivalent state changed digest")
	}
	reordered = replaceUserField(reordered, "userId", bson.Binary{Subtype: 4, Data: []byte{2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}})
	raw, err = bson.Marshal(userStateReply(reordered))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := parseApplicationUserState(raw, expected, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if first.DocumentSHA256 == changed.DocumentSHA256 {
		t.Fatal("identity change retained digest")
	}
}

func int32Is(value bson.RawValue, want int32) bool {
	got, ok := value.Int32OK()
	return ok && got == want
}
