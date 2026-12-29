// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestObserveGuestIdentity(t *testing.T) {
	for _, mode := range []string{"zonal", "global", "project", "zone", "id", "instance", "address", "hostname", "duplicate", "overflow", "exit", "expired", "host-key"} {
		t.Run(mode, func(t *testing.T) {
			reply := func(command string) ([]byte, uint32) {
				expected := "/usr/bin/sudo -n -- /opt/ctrldb-test/.release-" + strings.Repeat("a", 64) + "/ctrldb-agent guest-identity"
				if command != expected {
					t.Error("unexpected identity command")
				}
				v := GuestIdentity{Schema: "HostGuestIdentityV1", Project: "example-project", Zone: "projects/12345/zones/us-central1-a", InstanceID: "12345", Instance: "example-db", PrivateAddress: "10.20.0.2", Hostname: "example-db.us-central1-a.c.example-project.internal"}
				switch mode {
				case "global":
					v.Hostname = "example-db.c.example-project.internal"
				case "project":
					v.Project = "other-project"
				case "zone":
					v.Zone = "projects/12345/zones/us-central1-b"
				case "id":
					v.InstanceID = "54321"
				case "instance":
					v.Instance = "other-db"
				case "address":
					v.PrivateAddress = "10.20.0.3"
				case "hostname":
					v.Hostname = "attacker.example.invalid"
				}
				raw, _ := json.Marshal(v)
				if mode == "duplicate" {
					raw = append([]byte(`{"project":"example-project",`), raw[1:]...)
				}
				if mode == "overflow" {
					raw = bytes.Repeat([]byte("x"), 4097)
				}
				code := uint32(0)
				if mode == "exit" {
					code = 1
				}
				return append(raw, '\n'), code
			}
			conn, request, payload, commands := bootstrapSSH(t, strings.Repeat("a", 64), "identity", reply)
			if mode == "expired" {
				request.SSH.ExpiresAt = time.Now().Add(-time.Second)
			}
			if mode == "host-key" {
				request.SSH.HostKey = request.SSH.Signer.PublicKey()
			}
			got, err := ObserveGuestIdentity(context.Background(), conn, request, "example-db", "10.20.0.2")
			if mode == "zonal" || mode == "global" {
				if err != nil || got.Hostname == "" {
					t.Fatalf("identity: %v", err)
				}
			} else if err == nil || got != (GuestIdentity{}) {
				t.Fatal("invalid identity accepted")
			}
			if mode == "expired" || mode == "host-key" {
				select {
				case <-commands:
					t.Fatal("rejected access dispatched")
				default:
				}
			} else if data := <-payload; len(data) != 0 {
				t.Fatal("read-only query sent input")
			}
		})
	}
}
