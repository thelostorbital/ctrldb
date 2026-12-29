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

func retirementUserFixture(expected ApplicationRetirementUser, locked bool) bson.D {
	return replaceUserField(userStateFixture(expected.User, locked), "customData", bson.D{{Key: "ctrldbOperation", Value: expected.User.OperationID}, {Key: "ctrldbRotation", Value: expected.RotationOperationID}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(expected.LockAfter)}})
}

func TestApplicationRetirementStateRequiresExactMetadataAndAuthorization(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	baseline := ApplicationRetirementUser{ApplicationUser{"example-a", "readWrite", []string{"example_app"}, "op-provision"}, "op-rotation", now.Add(24 * time.Hour)}
	for _, fault := range []string{"none", "locked", "due-active", "due-locked", "missing", "ordinary", "owner", "rotation", "deadline", "deadline-string", "deadline-number", "extra", "duplicate", "zero-uuid", "wrong-user", "roles", "restrictions", "credentials", "invalid-expected-operation", "same-operation", "fractional-millisecond", "non-utc", "zero-deadline", "negative-deadline", "future-observed-location"} {
		t.Run(fault, func(t *testing.T) {
			expected := baseline
			at := now
			locked := fault == "locked" || fault == "due-locked"
			if fault == "due-active" || fault == "due-locked" {
				expected.LockAfter = now.Add(-time.Hour)
			}
			user := retirementUserFixture(expected, locked)
			custom := bson.D{{Key: "ctrldbOperation", Value: expected.User.OperationID}, {Key: "ctrldbRotation", Value: expected.RotationOperationID}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(expected.LockAfter)}}
			switch fault {
			case "ordinary":
				custom = custom[:1]
			case "owner":
				custom[0].Value = "op-other"
			case "rotation":
				custom[1].Value = "op-other"
			case "deadline":
				custom[2].Value = bson.NewDateTimeFromTime(expected.LockAfter.Add(time.Millisecond))
			case "deadline-string":
				custom[2].Value = expected.LockAfter.Format(time.RFC3339Nano)
			case "deadline-number":
				custom[2].Value = expected.LockAfter.UnixMilli()
			case "extra":
				custom = append(custom, bson.E{Key: "extra", Value: true})
			case "duplicate":
				custom = append(custom, custom[2])
			case "invalid-expected-operation":
				expected.RotationOperationID = "invalid operation"
			case "same-operation":
				expected.RotationOperationID = expected.User.OperationID
			case "fractional-millisecond":
				expected.LockAfter = expected.LockAfter.Add(time.Nanosecond)
			case "non-utc":
				expected.LockAfter = expected.LockAfter.In(time.FixedZone("offset", 3600))
			case "zero-deadline":
				expected.LockAfter = time.Time{}
			case "negative-deadline":
				expected.LockAfter = time.Unix(-1, 0).UTC()
			case "future-observed-location":
				at = now.In(time.FixedZone("offset", 3600))
			}
			user = replaceUserField(user, "customData", custom)
			switch fault {
			case "zero-uuid":
				user = replaceUserField(user, "userId", bson.Binary{Subtype: 4, Data: make([]byte, 16)})
			case "wrong-user":
				user = replaceUserField(user, "user", "foreign-a")
			case "roles":
				user = replaceUserField(user, "roles", bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}})
			case "restrictions":
				user = replaceUserField(user, "authenticationRestrictions", bson.A{bson.D{{Key: "clientSource", Value: bson.A{"127.0.0.1/32"}}}})
			case "credentials":
				user = append(user, bson.E{Key: "credentials", Value: bson.D{}})
			}
			reply := userStateReply(user)
			if fault == "missing" {
				reply = userStateReply()
			}
			raw, err := bson.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseApplicationRetirementUser(raw, expected, at)
			valid := fault == "none" || fault == "locked" || fault == "due-active" || fault == "due-locked"
			if !valid {
				if !errors.Is(err, errApplicationAccess) || got != (ApplicationUserState{}) {
					t.Fatal("untrusted retirement state accepted")
				}
				return
			}
			state := "active"
			if locked {
				state = "authorizationLocked"
			}
			if err != nil || got.State != state || got.DocumentSHA256 == "" {
				t.Fatal("deadline inferred wrong authorization", err)
			}
			if _, err := parseApplicationUserState(raw, expected.User, at); err == nil {
				t.Fatal("ordinary reader accepted retirement metadata")
			}
		})
	}
}

func TestApplicationRetirementStateHashIncludesExactDeadline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	expected := ApplicationRetirementUser{ApplicationUser{"example-a", "read", []string{"example_app"}, "op-provision"}, "op-rotation", now.Add(24 * time.Hour)}
	read := func(user bson.D, r ApplicationRetirementUser) ApplicationUserState {
		raw, _ := bson.Marshal(userStateReply(user))
		got, err := parseApplicationRetirementUser(raw, r, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first := read(retirementUserFixture(expected, false), expected)
	reordered := replaceUserField(retirementUserFixture(expected, false), "customData", bson.D{{Key: "lockAfter", Value: bson.NewDateTimeFromTime(expected.LockAfter)}, {Key: "ctrldbRotation", Value: expected.RotationOperationID}, {Key: "ctrldbOperation", Value: expected.User.OperationID}})
	if read(reordered, expected) != first {
		t.Fatal("field order changed canonical state")
	}
	expected.LockAfter = expected.LockAfter.Add(time.Millisecond)
	if read(retirementUserFixture(expected, false), expected).DocumentSHA256 == first.DocumentSHA256 {
		t.Fatal("deadline absent from digest")
	}
}

func TestApplicationRetirementReaderIssuesOnlyBoundedUsersInfo(t *testing.T) {
	for _, fault := range []string{"none", "locked", "refused", "missing", "cancelled", "wrong-database", "invalid-input"} {
		t.Run(fault, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Millisecond)
			expected := ApplicationRetirementUser{ApplicationUser{"example-a", "readWrite", []string{"example_app"}, "op-provision"}, "op-rotation", now.Add(24 * time.Hour)}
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
			var reads atomic.Int32
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "usersInfo":
					reads.Add(1)
					if !textIs(command.Lookup("$db"), "admin") || !textIs(command.Lookup("usersInfo", "user"), expected.User.Name) || !textIs(command.Lookup("usersInfo", "db"), "admin") || !boolean(command.Lookup("showCredentials"), false) || !boolean(command.Lookup("showCustomData"), true) || !boolean(command.Lookup("showPrivileges"), true) || !boolean(command.Lookup("showAuthenticationRestrictions"), true) {
						t.Error("unsafe query")
					}
					if fault == "refused" {
						return bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private fixture details"}}, true
					}
					if fault == "missing" {
						return userStateReply(), true
					}
					return userStateReply(retirementUserFixture(expected, fault == "locked")), true
				case "hello", "ismaster", "isMaster", "endSessions":
					return nil, false
				default:
					t.Error("unexpected command", name)
					return bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}}, true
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			input, database := expected, "admin"
			if fault == "cancelled" {
				cancel()
			}
			if fault == "wrong-database" {
				database = "example_app"
			}
			if fault == "invalid-input" {
				input.LockAfter = time.Time{}
			}
			got, err := observeApplicationRetirementUser(ctx, client.Database(database), input)
			valid := fault == "none" || fault == "locked"
			if (err == nil) != valid {
				t.Fatal("retirement read", err)
			}
			if !valid && got != (ApplicationUserState{}) {
				t.Fatal("partial state returned")
			}
			wantReads := int32(1)
			if fault == "cancelled" || fault == "wrong-database" || fault == "invalid-input" {
				wantReads = 0
			}
			if reads.Load() != wantReads {
				t.Fatal("read retried or invalid input dispatched")
			}
		})
	}
}
