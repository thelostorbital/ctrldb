// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func TestMongoMaterialValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	address := netip.MustParseAddr("10.20.0.2")
	authority, err := host.NewAuthority(now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := authority.IssueServer("db.example.internal", address, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := host.NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := authority.CertificatePEM()
	digest := sha256.Sum256(ca)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "ca", "missing server", "missing replica", "password as replica", "dns", "address", "public address", "expired certificate", "claim outlives certificate"} {
		t.Run(fault, func(t *testing.T) {
			c := &Claim{}
			c.record.Request = Request{CASHA256: hex.EncodeToString(digest[:]), MemberDNS: "db.example.internal", ReplicaSet: "exampleRS", ExpiresAt: now.Add(5 * time.Minute)}
			m := MongoMaterials{CA: append([]byte(nil), ca...), ServerPEM: server, ReplicaKey: replica}
			ip, at := address, now
			switch fault {
			case "ca":
				m.CA = append(m.CA, 'x')
			case "missing server":
				m.ServerPEM = host.Secret{}
			case "missing replica":
				m.ReplicaKey = host.Secret{}
			case "password as replica":
				m.ReplicaKey, err = host.NewDatabasePassword()
				if err != nil {
					t.Fatal(err)
				}
			case "dns":
				c.record.Request.MemberDNS = "other.example.internal"
			case "address":
				ip = netip.MustParseAddr("10.20.0.3")
			case "public address":
				ip = netip.MustParseAddr("192.0.2.1")
			case "expired certificate":
				at = now.Add(25 * time.Hour)
			case "claim outlives certificate":
				c.record.Request.ExpiresAt = now.Add(24 * time.Hour)
			}
			files, fingerprint, err := c.mongoMaterialFiles(layout, ip, m, at)
			defer func() {
				for _, data := range files {
					clear(data)
				}
			}()
			if fault != "none" {
				if err == nil || files != nil || fingerprint != "" {
					t.Fatal("invalid material accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 4 || len(fingerprint) != 64 {
				t.Fatal("missing configuration or certificate evidence")
			}
			if !bytes.Equal(files["tls/mongod/mongod.pem"], server.CopyBytes()) || !bytes.Equal(files["secrets/mongod-keyfile"], replica.CopyBytes()) {
				t.Fatal("material changed")
			}
			if bytes.Contains(files["config/mongod.json"], replica.CopyBytes()) {
				t.Fatal("configuration contains secret")
			}
		})
	}
}
