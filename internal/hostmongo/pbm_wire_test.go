// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// Exercise the pinned driver's actual wire serialization. Authentication/TLS
// are tested separately; this fixture cannot establish provider acceptance.
func TestPBMFindDriverTimeoutHasOneWireField(t *testing.T) {
	t.Run("heartbeat", func(t *testing.T) { testPBMFindWire(t, pbmFindCommand(), "pbmAgents") })
	t.Run("storage", func(t *testing.T) { testPBMFindWire(t, pbmStorageFindCommand(), "pbmConfig") })
}

func testPBMFindWire(t *testing.T, query bson.D, collection string) {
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
	fixture := &pbmWireFixture{commands: make(chan bson.Raw, 4)}
	// Substitute only transport/authentication. Preserve production timeouts,
	// topology, pool and retry settings when serializing the real find command.
	opts.Auth, opts.TLSConfig, opts.Dialer = nil, nil, fixture
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Disconnect(ctx); err != nil {
			t.Error("disconnect", err)
		}
		fixture.work.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := pbmCommand(ctx, client.Database("admin"), query); err != nil {
		t.Fatal("production query rejected by duplicate-field wire check", err)
	}
	var sent bson.Raw
	select {
	case sent = <-fixture.commands:
	case <-ctx.Done():
		t.Fatal("find never reached transport")
	}
	elements, err := sent.Elements()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, element := range elements {
		if seen[element.Key()] {
			t.Fatal("duplicate wire field", element.Key())
		}
		seen[element.Key()] = true
	}
	timeout, ok := sent.Lookup("maxTimeMS").Int64OK()
	if !ok || timeout <= 0 || timeout > 5000 {
		t.Fatal("driver did not preserve bounded server execution")
	}
	if !textIs(sent.Lookup("find"), collection) || !integer(sent.Lookup("limit"), 2) || !integer(sent.Lookup("batchSize"), 2) || !boolean(sent.Lookup("singleBatch"), true) {
		t.Fatal("registry query bounds changed")
	}
	filter, ok := sent.Lookup("filter").DocumentOK()
	if !ok || len(filter) != 5 {
		t.Fatal("query no longer detects unexpected agents")
	}
	if collection == "pbmConfig" {
		concern, err := subdocument(sent.Lookup("readConcern"), "level")
		if err != nil || len(concern) != 1 || !textIs(concern["level"], "majority") {
			t.Fatal("storage read can observe an uncommitted configuration")
		}
	}
	// Reproduce the observed provider rejection using the same driver and
	// timeout. The fixture rejects duplicate keys on the serialized wire body.
	broken := append(append(bson.D(nil), query...), bson.E{Key: "maxTimeMS", Value: int64(5000)})
	_, err = pbmCommand(ctx, client.Database("admin"), broken)
	var commandError mongo.CommandError
	if !errors.As(err, &commandError) || commandError.Code != 40413 {
		t.Fatal("fixture did not reproduce duplicate timeout rejection", err)
	}
}

type pbmWireFixture struct {
	commands        chan bson.Raw
	dropInsertReply bool
	commandReply    func(bson.Raw) (bson.D, bool)
	work            sync.WaitGroup
}

func (f *pbmWireFixture) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx.Err() != nil || network != "tcp" || address != "127.0.0.1:27017" {
		return nil, errors.New("fixture destination refused")
	}
	client, server := net.Pipe()
	f.work.Add(1)
	go func() { defer f.work.Done(); f.serve(server) }()
	return client, nil
}

func (f *pbmWireFixture) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(6*time.Second)) != nil {
		return
	}
	for {
		header := make([]byte, 16)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(header)
		if size < 21 || size > 64<<10 {
			return
		}
		body := make([]byte, int(size)-16)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		opcode := binary.LittleEndian.Uint32(header[12:])
		var command bson.Raw
		switch opcode {
		case 2004: // Legacy OP_QUERY handshake.
			end := 4
			for end < len(body) && body[end] != 0 {
				end++
			}
			if end+9 >= len(body) {
				return
			}
			command = bson.Raw(body[end+9:])
		case 2013: // OP_MSG body and optional document sequences.
			if len(body) < 5 || body[4] != 0 {
				return
			}
			doc, rest, ok := wiremessage.ReadMsgSectionSingleDocument(body[5:])
			if !ok {
				return
			}
			command = bson.Raw(doc)
			if len(rest) != 0 {
				var fields bson.D
				if bson.Unmarshal(command, &fields) != nil {
					return
				}
				for len(rest) != 0 {
					if rest[0] != 1 {
						return
					}
					identifier, docs, remaining, ok := wiremessage.ReadMsgSectionDocumentSequence(rest[1:])
					if !ok {
						return
					}
					values := bson.A{}
					for _, d := range docs {
						values = append(values, bson.Raw(d))
					}
					fields = append(fields, bson.E{Key: identifier, Value: values})
					rest = remaining
				}
				encoded, err := bson.Marshal(fields)
				if err != nil {
					return
				}
				command = bson.Raw(encoded)
			}
		default:
			return
		}
		if command.Validate() != nil {
			return
		}
		response := bson.D{{Key: "ok", Value: 1}, {Key: "isWritablePrimary", Value: true}, {Key: "ismaster", Value: true}, {Key: "minWireVersion", Value: 0}, {Key: "maxWireVersion", Value: 25}, {Key: "maxBsonObjectSize", Value: 16777216}, {Key: "maxMessageSizeBytes", Value: 48000000}, {Key: "maxWriteBatchSize", Value: 100000}, {Key: "setName", Value: "example"}, {Key: "hosts", Value: bson.A{"127.0.0.1:27017"}}, {Key: "me", Value: "127.0.0.1:27017"}, {Key: "logicalSessionTimeoutMinutes", Value: 30}}
		if textIs(command.Lookup("insert"), "pbmCmd") || textIs(command.Lookup("find"), "pbmCmd") || textIs(command.Lookup("find"), "pbmBackups") || textIs(command.Lookup("find"), "pbmAgents") || textIs(command.Lookup("find"), "pbmConfig") || textIs(command.Lookup("insert"), "pbmConfig") || textIs(command.Lookup("listIndexes"), "pbmConfig") {
			select {
			case f.commands <- append(bson.Raw(nil), command...):
			default:
				return
			}
			switch {
			case textIs(command.Lookup("insert"), "pbmConfig"), textIs(command.Lookup("insert"), "pbmCmd"):
				if f.dropInsertReply {
					return
				}
				response = bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: int32(1)}}
			case textIs(command.Lookup("listIndexes"), "pbmConfig"):
				primary, profile := storageIndexFixture()
				response = storageReply(primary, profile)
			default:
				response = bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin." + command.Lookup("find").StringValue()}, {Key: "firstBatch", Value: bson.A{}}}}}
			}
			elements, err := command.Elements()
			if err != nil {
				return
			}
			seen := map[string]bool{}
			for _, element := range elements {
				if seen[element.Key()] {
					response = bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: 40413}, {Key: "errmsg", Value: "duplicate field"}}
					break
				}
				seen[element.Key()] = true
			}
		}
		if f.commandReply != nil {
			if custom, handled := f.commandReply(command); handled {
				// A handled nil reply simulates a server-side effect followed
				// by transport loss before acknowledgement.
				if custom == nil {
					return
				}
				response = custom
			}
		}
		encoded, err := bson.Marshal(response)
		if err != nil {
			return
		}
		offset := 21
		if opcode == 2004 {
			offset = 36
		}
		reply := make([]byte, offset+len(encoded))
		binary.LittleEndian.PutUint32(reply, uint32(len(reply)))
		binary.LittleEndian.PutUint32(reply[4:], 1)
		copy(reply[8:12], header[4:8])
		if opcode == 2004 {
			binary.LittleEndian.PutUint32(reply[12:], 1)
			binary.LittleEndian.PutUint32(reply[32:], 1)
		} else {
			binary.LittleEndian.PutUint32(reply[12:], 2013)
		}
		copy(reply[offset:], encoded)
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}
