// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

func TestApplicationWritePreservesExistingDocuments(t *testing.T) {
	for _, scenario := range []string{"success", "wrong-read", "read-error", "delete-error", "delete-zero", "insert-error"} {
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
			var mu sync.Mutex
			documents := map[string]bool{"existing-application-document": true, "concurrent-probe-marker": true}
			var marker string
			var commands []string
			fixture := &pbmWireFixture{commandReply: func(command bson.Raw) (bson.D, bool) {
				mu.Lock()
				defer mu.Unlock()
				fields, err := command.Elements()
				if err != nil || len(fields) == 0 {
					t.Error("invalid command")
					return nil, false
				}
				name := fields[0].Key()
				if name == "isMaster" || name == "ismaster" || name == "hello" || name == "endSessions" {
					return nil, false
				}
				commands = append(commands, name)
				if !textIs(command.Lookup(name), "ctrldb_access_probe") || !textIs(command.Lookup("$db"), "example_app") {
					t.Error("wrong probe namespace")
				}
				failure := bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 13}, {Key: "errmsg", Value: "fixture refusal"}}
				if name == "insert" || name == "delete" {
					concern := command.Lookup("writeConcern").Document()
					if !textIs(concern.Lookup("w"), "majority") {
						t.Error("write lacks majority acknowledgement")
					}
				}
				switch name {
				case "insert":
					docs, err := command.Lookup("documents").Array().Values()
					if err != nil || len(docs) != 1 {
						t.Error("expected one marker")
						return failure, true
					}
					marker = docs[0].Document().Lookup("_id").StringValue()
					if len(marker) != 32 || documents[marker] {
						t.Error("marker is not fresh")
					}
					if scenario == "insert-error" {
						return failure, true
					}
					documents[marker] = true
					return bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: int32(1)}}, true
				case "find":
					filter := command.Lookup("filter").Document()
					elements, _ := filter.Elements()
					if len(elements) != 1 || !textIs(filter.Lookup("_id"), marker) {
						t.Error("read is not scoped to marker")
					}
					if scenario == "read-error" {
						return failure, true
					}
					value := marker
					if scenario == "wrong-read" {
						value = "different-document"
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "example_app.ctrldb_access_probe"}, {Key: "firstBatch", Value: bson.A{bson.D{{Key: "_id", Value: value}}}}}}}, true
				case "delete":
					deletes, err := command.Lookup("deletes").Array().Values()
					if err != nil || len(deletes) != 1 {
						t.Error("expected one deletion")
						return failure, true
					}
					deletion := deletes[0].Document()
					filter := deletion.Lookup("q").Document()
					elements, _ := filter.Elements()
					if len(elements) != 1 || !textIs(filter.Lookup("_id"), marker) || !integer(deletion.Lookup("limit"), 1) {
						t.Error("delete is not limited to own marker")
						return failure, true
					}
					if scenario == "delete-error" {
						return failure, true
					}
					count := int32(1)
					if scenario == "delete-zero" {
						count = 0
					} else {
						delete(documents, marker)
					}
					return bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: count}}, true
				default:
					t.Error("unexpected mutation or command", name)
					if name == "drop" {
						clear(documents)
					}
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
			collection := client.Database("example_app").Collection("ctrldb_access_probe", options.Collection().SetWriteConcern(writeconcern.Majority()))
			err = proveApplicationWrite(ctx, collection)
			if scenario == "success" && err != nil {
				t.Fatal(err)
			}
			if scenario != "success" && !errors.Is(err, errApplicationAccess) {
				t.Fatal("failed probe accepted", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !documents["existing-application-document"] || !documents["concurrent-probe-marker"] {
				t.Fatal("probe removed unrelated data")
			}
			expected := 3
			if scenario == "insert-error" {
				expected = 1
			}
			if len(commands) != expected {
				t.Fatalf("unexpected command sequence: %v", commands)
			}
			if (scenario == "success" || scenario == "wrong-read" || scenario == "read-error") && documents[marker] {
				t.Fatal("own marker was not cleaned up")
			}
		})
	}
}
