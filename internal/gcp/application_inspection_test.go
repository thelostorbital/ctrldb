// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func applicationInspectionSSH(t *testing.T, hostKey ssh.Signer, h *ApplicationHistory, changes ...func(*hostoperation.ApplicationUsersObservation)) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	clientSide, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	serverSide, err := listener.Accept()
	if err != nil {
		_ = clientSide.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("maintenance SSH server stalled")
		}
	})
	go func() {
		raw := serverSide
		defer func() { _ = raw.Close() }()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(hostKey)
		server, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			done <- errApplicationHistory
			return
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = channel.Close() }()
		exec, ok := <-reqs
		var command struct{ Command string }
		if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil || !strings.Contains(command.Command, " && /usr/bin/sudo -n -- ") || !strings.Contains(command.Command, " inspect-application-users --stack ") {
			done <- errApplicationHistory
			return
		}
		_ = exec.Reply(true, nil)
		input, err := io.ReadAll(io.LimitReader(channel, int64(hostoperation.MaxMaintenanceEnvelopeBytes+1)))
		if err != nil || len(input) != 0 {
			done <- errApplicationHistory
			return
		}
		now := time.Now().UTC()
		receiptRaw, _ := json.Marshal(h.receipt)
		desired, err := host.RenderProvisionedAccess(h.configuration)
		if err != nil {
			done <- err
			return
		}
		report := hostoperation.ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: h.grant.SHA256(), ConfigurationSHA256: desired.SHA256(), OriginalReceiptSHA256: backupHash(receiptRaw), Resources: h.grant.Configuration().Resources, ObservedAt: now, ValidUntil: now.Add(15 * time.Second), Pairs: []hostoperation.ApplicationPairObservation{}}
		for _, p := range h.receipt.Profiles {
			a, b := p.Identity, p.Standby
			a.ObservedAt = now
			b.ObservedAt = now
			count := func(user string) hostmongo.ApplicationConnections {
				return hostmongo.ApplicationConnections{ReplicaSet: h.grant.Configuration().ReplicaSet, Node: h.grant.Configuration().MemberDNS, User: user, AuthDB: "admin", StartedAt: now, ObservedAt: now}
			}
			report.Pairs = append(report.Pairs, hostoperation.ApplicationPairObservation{Profile: p.Profile, OriginalA: p.Identity, OriginalB: p.Standby, A: a, B: b, ConnectionsA: count(a.User), ConnectionsB: count(b.User)})
		}
		for _, change := range changes {
			change(&report)
		}
		body, err := json.Marshal(report)
		if err == nil {
			_, err = channel.Write(append(body, '\n'))
		}
		if err == nil {
			_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
		}
		done <- err
	}()
	return clientSide
}

func TestOriginalApplicationInspectionUsesFreshProviderAndOriginalPinnedSSH(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	dir, op, _, _ := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	newSigner := func() ssh.Signer {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	server, login := newSigner(), newSigner()
	for _, fault := range []string{"none", "nil-history", "wrong-target", "wrong-session", "project", "profile", "stale-profile", "pin", "stale-pin", "permission", "connect", "expired", "clock-reversal", "canceled", "changed-before", "changed-during", "after-project", "snapshot-access", "short-profile", "short-pin"} {
		t.Run(fault, func(t *testing.T) {
			c := h.grant.Configuration()
			target := hosttransport.ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
			access := hosttransport.Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: h.grant.SessionKeySHA256(), HostKey: server.PublicKey(), Signer: login, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second), ControlRead: &target}
			candidate := h
			calls, connections := 0, 0
			name := "host-admission-" + op + ".protection.access.verified.json"
			original := h.source.files[name]
			defer func() {
				if os.WriteFile(filepath.Join(dir.Path(), name), original, 0600) != nil {
					t.Fatal("restore history")
				}
			}()
			change := func() {
				if os.WriteFile(filepath.Join(dir.Path(), name), []byte(`{}`), 0600) != nil {
					t.Fatal("change history")
				}
			}
			reads := growthGuestReads{
				identity: func(context.Context) (string, error) {
					calls++
					if fault == "permission" {
						return "", errors.New("permission")
					}
					if fault == "project" || fault == "after-project" && calls == 2 {
						return "999", nil
					}
					if fault == "changed-during" && calls == 2 {
						change()
					}
					if fault == "snapshot-access" {
						target.InstanceID = "999"
					}
					return h.source.number, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					at := time.Now().UTC()
					username := access.User
					if fault == "profile" {
						username = "foreign"
					}
					if fault == "stale-profile" {
						at = at.Add(-time.Minute)
					}
					until := access.ExpiresAt
					if fault == "short-profile" {
						until = at.Add(5 * time.Second)
					}
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: username, digest: backupHash([]byte("profile")), observedAt: at, validUntil: until}, nil
				},
				pin: func(_ context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					key := server.PublicKey()
					if fault == "pin" {
						key = login.PublicKey()
					}
					if fault == "stale-pin" {
						at = at.Add(-time.Minute)
					}
					until := access.ExpiresAt
					if fault == "short-pin" {
						until = at.Add(5 * time.Second)
					}
					return BootstrapHostKeyObservation{target: t, public: key.Marshal(), observedAt: at, validUntil: until}, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect" {
						return nil, errors.New("connect")
					}
					return applicationInspectionSSH(t, server, h), nil
				},
			}
			clock := func() time.Time { return time.Now().UTC() }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil-history":
				candidate = nil
			case "wrong-target":
				target.InstanceID = "999"
			case "wrong-session":
				access.SessionKeySHA256 = strings.Repeat("f", 64)
			case "canceled":
				cancel()
			case "changed-before":
				change()
			case "expired", "clock-reversal":
				at := time.Now().UTC()
				ticks := 0
				clock = func() time.Time {
					ticks++
					if ticks == 1 {
						return at
					}
					if fault == "expired" {
						return at.Add(2 * time.Minute)
					}
					return at.Add(-time.Second)
				}
			}
			got, err := observeOriginalApplicationUsers(ctx, candidate, access, clock, reads)
			good := fault == "none" || fault == "snapshot-access" || fault == "short-profile" || fault == "short-pin"
			if good {
				desired, _ := host.RenderProvisionedAccess(h.configuration)
				if (fault == "short-profile" || fault == "short-pin") && got.ValidUntil().After(time.Now().UTC().Add(5*time.Second)) {
					t.Fatal("provider expiry not retained")
				}
				if err != nil || !got.Matches(h.grant, desired, h.receipt, time.Now().UTC()) || calls != 2 || connections != 1 {
					t.Fatal("valid connected inspection", err, calls, connections)
				}
			} else if err == nil || got.JSON() != nil {
				t.Fatal("unsafe inspection", fault)
			}
			if !good && fault != "connect" && fault != "changed-during" && fault != "after-project" && connections != 0 {
				t.Fatal("invalid provider evidence reached SSH")
			}
		})
	}
	var client *ReadClient
	if got, err := client.ObserveOriginalApplicationUsers(context.Background(), h, hosttransport.Request{}); err == nil || got.JSON() != nil {
		t.Fatal("nil client accepted")
	}
}
