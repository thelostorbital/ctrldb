// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func mongoStageFixture(t *testing.T) (*Claim, host.EngineFiles, MongoMaterials, time.Time) {
	t.Helper()
	root, request, key, now := fixture(t)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := host.NewAuthority(now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := authority.IssueServer(request.MemberDNS, netip.MustParseAddr("10.20.0.2"), now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := host.NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	m := MongoMaterials{CA: authority.CertificatePEM(), ServerPEM: server, ReplicaKey: replica}
	digest := sha256.Sum256(m.CA)
	request.CASHA256, request.EngineSHA256 = hex.EncodeToString(digest[:]), engine.SHA256()
	c := acquire(t, root, request, key, now)
	values := fixtureMetadataValues()
	values["/computeMetadata/v1/instance/network-interfaces/"] = "0/\n"
	values["/computeMetadata/v1/instance/network-interfaces/0/ip"] = "10.20.0.2"
	values["/computeMetadata/v1/instance/hostname"] = request.MemberDNS
	c.metadata = &http.Client{Transport: identityTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader(values[r.URL.Path]))}, nil
	})}
	// Test-owned temporary directory needs write permission for Go's cleanup.
	t.Cleanup(func() { _ = root.Chmod("tls/mongod", 0700) })
	return c, engine, m, now
}

func TestMongoStagingPinsFilesAndPreservesEvidence(t *testing.T) {
	for _, fault := range []string{"none", "directory mode", "config mode", "result contents", "closed"} {
		t.Run(fault, func(t *testing.T) {
			c, engine, m, now := mongoStageFixture(t)
			s, err := c.stageMongoInputs(context.Background(), engine, netip.MustParseAddr("10.20.0.2"), m, now, os.Geteuid(), os.Getegid())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Verify(context.Background(), now); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"mongo.inputs.intent.json", "mongo.inputs.result.json"} {
				data, err := c.root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, m.ReplicaKey.CopyBytes()) || bytes.Contains(data, []byte("PRIVATE KEY")) {
					t.Fatal("secret in receipt")
				}
			}
			switch fault {
			case "directory mode":
				err = c.root.Chmod("tls/mongod", 0700)
			case "config mode":
				err = c.root.Chmod("config/mongod.json", 0600)
			case "result contents":
				err = c.root.WriteFile("mongo.inputs.result.json", []byte("tampered"), 0600)
			case "closed":
				copy := *s
				copy.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "none" && s.Verify(context.Background(), now) == nil {
				t.Fatal("changed staging accepted")
			}
			if _, err := c.stageMongoInputs(context.Background(), engine, netip.MustParseAddr("10.20.0.2"), m, now, os.Geteuid(), os.Getegid()); err == nil {
				t.Fatal("staging replay accepted")
			}
			if _, err := c.root.Stat("secrets/mongod-keyfile"); err != nil {
				t.Fatal("closure or refusal erased inputs")
			}
		})
	}
}

func TestMongoStagingPreservesExistingDirectoryAndBlocksRetry(t *testing.T) {
	c, engine, m, now := mongoStageFixture(t)
	if err := c.root.Mkdir("config", 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.root.WriteFile("config/existing", []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.stageMongoInputs(context.Background(), engine, netip.MustParseAddr("10.20.0.2"), m, now, os.Geteuid(), os.Getegid()); err == nil {
			t.Fatal("existing directory adopted")
		}
	}
	data, err := c.root.ReadFile("config/existing")
	if err != nil || string(data) != "preserve" {
		t.Fatal("pre-existing data changed")
	}
	if _, err := c.root.Stat("mongo.inputs.intent.json"); err != nil {
		t.Fatal("lost intent")
	}
	if _, err := c.root.Stat("mongo.inputs.result.json"); !os.IsNotExist(err) {
		t.Fatal("false completion record")
	}
}

func TestMongoStagingRefusesBeforeIntent(t *testing.T) {
	for _, fault := range []string{"cancelled", "missing key", "network", "engine"} {
		t.Run(fault, func(t *testing.T) {
			c, engine, m, now := mongoStageFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ip := netip.MustParseAddr("10.20.0.2")
			switch fault {
			case "cancelled":
				cancel()
			case "missing key":
				m.ReplicaKey = host.Secret{}
			case "network":
				ip = netip.MustParseAddr("10.20.0.3")
			case "engine":
				engine = host.EngineFiles{}
			}
			if _, err := c.stageMongoInputs(ctx, engine, ip, m, now, os.Geteuid(), os.Getegid()); err == nil {
				t.Fatal("unapproved inputs staged")
			}
			for _, name := range []string{"mongo.inputs.intent.json", "config", "tls", "secrets"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refusal created staging state")
				}
			}
		})
	}
}

func TestMongoStagingInterruptionPreservesPartialIntent(t *testing.T) {
	c, engine, m, now := mongoStageFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	original := c.metadata.Transport
	c.metadata.Transport = identityTransport(func(r *http.Request) (*http.Response, error) {
		if _, err := c.root.Lstat("config"); err == nil {
			cancel()
		}
		return original.RoundTrip(r)
	})
	if _, err := c.stageMongoInputs(ctx, engine, netip.MustParseAddr("10.20.0.2"), m, now, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("interrupted staging succeeded")
	}
	for _, name := range []string{"mongo.inputs.intent.json", "config"} {
		if _, err := c.root.Lstat(name); err != nil {
			t.Fatal("partial evidence erased")
		}
	}
	for _, name := range []string{"mongo.inputs.result.json", "tls", "secrets"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("continued after cancellation")
		}
	}
	c.metadata.Transport = original
	if _, err := c.stageMongoInputs(context.Background(), engine, netip.MustParseAddr("10.20.0.2"), m, now, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("partial attempt retried")
	}
}
