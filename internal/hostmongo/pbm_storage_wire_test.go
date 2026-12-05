// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// The real pinned driver serializes these production commands. Only the
// transport/authentication are substituted; this is not live server acceptance.
func TestPBMStorageDriverWireAndLostInsertReply(t *testing.T) {
	for _, scenario := range []string{"insert", "lost insert reply", "indexes", "backup insert", "lost backup insert reply"} {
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
			fixture := &pbmWireFixture{commands: make(chan bson.Raw, 8), dropInsertReply: (scenario == "lost insert reply" || scenario == "lost backup insert reply")}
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
				if len(fixture.commands) != 0 {
					t.Error("driver repeated the command")
				}
			}()
			_, document := storageFixture(t)
			raw := rawBSON(t, document)
			query := pbmStorageInsertCommand(raw)
			if scenario == "backup insert" || scenario == "lost backup insert reply" {
				raw, err = backupCommandDocument(bson.NewObjectID(), time.Now().UTC().Unix())
				if err != nil {
					t.Fatal(err)
				}
				query = backupInsertCommand(raw)
			}
			if scenario == "indexes" {
				query = pbmStorageIndexesCommand()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			reply, err := pbmCommand(ctx, client.Database("admin"), query)
			if scenario == "lost insert reply" || scenario == "lost backup insert reply" {
				if err == nil {
					t.Fatal("lost acknowledgement reported success")
				}
			} else if err != nil {
				t.Fatal("production command failed", err)
			} else if scenario == "indexes" {
				if verifyPBMStorageIndexes(reply) != nil {
					t.Fatal("index response not accepted")
				}
			} else if !acknowledgedPBMInsert(reply) {
				t.Fatal("write acknowledgement not accepted")
			}
			var sent bson.Raw
			select {
			case sent = <-fixture.commands:
			case <-ctx.Done():
				t.Fatal("command never reached wire")
			}
			elements, err := sent.Elements()
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, field := range elements {
				if seen[field.Key()] {
					t.Fatal("duplicate wire field", field.Key())
				}
				seen[field.Key()] = true
			}
			max, ok := sent.Lookup("maxTimeMS").Int64OK()
			if !ok || max <= 0 || max > 5000 {
				t.Fatal("unbounded command")
			}
			if _, err := sent.LookupErr("txnNumber"); err == nil {
				t.Fatal("retryable-write transaction attached")
			}
			if scenario == "indexes" {
				cursor := sent.Lookup("cursor").Document()
				if !integer(cursor.Lookup("batchSize"), 3) {
					t.Fatal("index cursor bound changed")
				}
				return
			}
			collection := "pbmConfig"
			if scenario == "backup insert" || scenario == "lost backup insert reply" {
				collection = "pbmCmd"
			}
			if !textIs(sent.Lookup("insert"), collection) {
				t.Fatal("wrong command collection")
			}
			docs, err := sent.Lookup("documents").Array().Values()
			if err != nil || len(docs) != 1 || !bytes.Equal(docs[0].Document(), raw) {
				t.Fatal("approved insert document changed on wire")
			}
			concern := sent.Lookup("writeConcern").Document()
			if !textIs(concern.Lookup("w"), "majority") || !integer(concern.Lookup("wtimeout"), 5000) || !boolean(sent.Lookup("ordered"), true) {
				t.Fatal("write acknowledgement requirements changed")
			}
			for _, forbidden := range []string{"upsert", "bypassDocumentValidation"} {
				if _, err := sent.LookupErr(forbidden); err == nil {
					t.Fatal("unexpected write capability", forbidden)
				}
			}
		})
	}
}
