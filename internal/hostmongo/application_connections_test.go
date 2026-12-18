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

func connectionRow(id int64, active bool, users ...bson.D) bson.D {
	entries := bson.A{}
	for _, user := range users {
		entries = append(entries, user)
	}
	return bson.D{{Key: "connectionId", Value: id}, {Key: "active", Value: active}, {Key: "effectiveUsers", Value: entries}}
}
func effectiveUser(name, database string) bson.D {
	return bson.D{{Key: "user", Value: name}, {Key: "db", Value: database}}
}

func TestApplicationConnectionIdentity(t *testing.T) {
	target := effectiveUser("example-a", "admin")
	cases := []struct {
		name                     string
		row                      bson.D
		matched, active, invalid bool
	}{
		{"active", connectionRow(1, true, target), true, true, false},
		{"idle", connectionRow(1, false, target), true, false, false},
		{"other-db", connectionRow(1, true, effectiveUser("example-a", "other")), false, false, false},
		{"other-user", connectionRow(1, true, effectiveUser("example-b", "admin")), false, false, false},
		{"multiple-users", connectionRow(1, true, effectiveUser("example-b", "admin"), target), true, true, false},
		{"split-match", connectionRow(1, true, effectiveUser("example-a", "other"), effectiveUser("other", "admin")), false, false, false},
		{"internal", bson.D{{Key: "active", Value: true}}, false, false, false},
		{"no-active", bson.D{{Key: "effectiveUsers", Value: bson.A{target}}, {Key: "connectionId", Value: int64(1)}}, false, false, true},
		{"no-connection", bson.D{{Key: "effectiveUsers", Value: bson.A{target}}, {Key: "active", Value: false}}, false, false, true},
		{"zero-connection", connectionRow(0, false, target), false, false, true},
		{"malformed-users", bson.D{{Key: "effectiveUsers", Value: "redacted"}}, false, false, true},
		{"missing-auth-db", connectionRow(1, true, bson.D{{Key: "user", Value: "example-a"}}), false, false, true},
		{"duplicate-active", append(connectionRow(1, true, target), bson.E{Key: "active", Value: false}), false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := bson.Marshal(c.row)
			if err != nil {
				t.Fatal(err)
			}
			matched, active, _, err := applicationConnection(raw, "example-a")
			if c.invalid {
				if !errors.Is(err, errApplicationAccess) {
					t.Fatal("invalid observation accepted", err)
				}
				return
			}
			if err != nil || matched != c.matched || active != c.active {
				t.Fatalf("got matched=%v active=%v err=%v", matched, active, err)
			}
		})
	}
}

func TestApplicationConnectionsCompleteCursor(t *testing.T) {
	for _, scenario := range []string{"success", "empty", "permission-denied", "getmore-error", "malformed", "duplicate"} {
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
			identity := Identity{"example", "db.example.internal"}
			opts, err := clientOptions(identity, ca.CertificatePEM(), password, now)
			if err != nil {
				t.Fatal(err)
			}
			var aggregates, getmores atomic.Int32
			target := effectiveUser("example-a", "admin")
			response := func(batch string, id int64, rows bson.A) bson.D {
				return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: id}, {Key: "ns", Value: "admin.$cmd.aggregate"}, {Key: batch, Value: rows}}}}
			}
			failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "private server text"}}
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				fields, _ := command.Elements()
				name := fields[0].Key()
				switch name {
				case "aggregate":
					aggregates.Add(1)
					if !textIs(command.Lookup("$db"), "admin") || !integer(command.Lookup("aggregate"), 1) {
						t.Error("wrong namespace")
					}
					pipeline := command.Lookup("pipeline").Array()
					stages, _ := pipeline.Values()
					if len(stages) != 2 {
						t.Error("unexpected pipeline")
						return failure, true
					}
					current := stages[0].Document().Lookup("$currentOp").Document()
					for _, key := range []string{"allUsers", "idleConnections"} {
						if !boolean(current.Lookup(key), true) {
							t.Error("missing connection visibility", key)
						}
					}
					for _, key := range []string{"idleSessions", "idleCursors"} {
						if !boolean(current.Lookup(key), false) {
							t.Error("duplicate record source enabled", key)
						}
					}
					project := stages[1].Document().Lookup("$project").Document()
					projected, _ := project.Elements()
					if len(projected) != 4 || !integer(project.Lookup("_id"), 0) {
						t.Error("unexpected projected fields")
					}
					for _, key := range []string{"effectiveUsers", "active", "connectionId"} {
						if !integer(project.Lookup(key), 1) {
							t.Error("missing projected field", key)
						}
					}
					if scenario == "permission-denied" {
						return failure, true
					}
					if scenario == "empty" {
						return response("firstBatch", 0, bson.A{}), true
					}
					return response("firstBatch", 17, bson.A{connectionRow(1, true, target), connectionRow(2, false, effectiveUser("example-a", "other")), bson.D{{Key: "active", Value: true}}}), true
				case "getMore":
					getmores.Add(1)
					if !integer(command.Lookup("getMore"), 17) {
						t.Error("wrong cursor")
					}
					if scenario == "getmore-error" {
						return failure, true
					}
					row := connectionRow(3, false, effectiveUser("example-b", "admin"), target)
					if scenario == "malformed" {
						row = bson.D{{Key: "effectiveUsers", Value: bson.A{target}}}
					}
					if scenario == "duplicate" {
						row = connectionRow(1, false, target)
					}
					return response("nextBatch", 0, bson.A{row}), true
				case "killCursors":
					return bson.D{{Key: "ok", Value: 1}, {Key: "cursorsKilled", Value: bson.A{int64(17)}}, {Key: "cursorsNotFound", Value: bson.A{}}, {Key: "cursorsAlive", Value: bson.A{}}, {Key: "cursorsUnknown", Value: bson.A{}}}, true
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
			got, err := observeApplicationConnections(ctx, client.Database("admin"), identity, "example-a")
			if scenario != "success" && scenario != "empty" {
				if !errors.Is(err, errApplicationAccess) || got != (ApplicationConnections{}) {
					t.Fatal("partial evidence escaped", got, err)
				}
			} else {
				expected := 1
				if scenario == "empty" {
					expected = 0
				}
				if err != nil || got.Active != expected || got.Idle != expected || got.User != "example-a" || got.AuthDB != "admin" || got.Node != identity.MemberDNS || got.StartedAt.IsZero() || got.ObservedAt.Before(got.StartedAt) {
					t.Fatal("wrong observation", got, err)
				}
			}
			if aggregates.Load() != 1 {
				t.Fatal("query retried or absent")
			}
			expectedMore := int32(1)
			if scenario == "empty" || scenario == "permission-denied" {
				expectedMore = 0
			}
			if getmores.Load() != expectedMore {
				t.Fatal("cursor incomplete or retried")
			}
		})
	}
}
