// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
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
func fixture(t *testing.T, mode string) (net.Conn, Request, <-chan string, <-chan struct{}) {
	t.Helper()
	host, user := signer(t), signer(t)
	ca := signer(t)
	if mode == "certificate" {
		now := time.Now().UTC()
		cert := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"operator"}, ValidAfter: uint64(now.Unix() - 1), ValidBefore: uint64(now.Unix() + 299)}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		bound, err := (&LoginKey{user}).CertificateSigner(ssh.MarshalAuthorizedKey(cert), "operator", now)
		if err != nil {
			t.Fatal(err)
		}
		user = bound
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	commands := make(chan string, 1)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if mode == "certificate" {
			checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.PublicKey().Marshal()) }}
			return checker.Authenticate(meta, k)
		}
		if !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errSession
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	if mode == "mixed-keys" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		alternate, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(alternate)
	}
	go func() {
		defer close(done)
		defer func() { _ = listener.Close() }()
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			if incoming.ChannelType() != "session" {
				_ = incoming.Reject(ssh.UnknownChannelType, "refused")
				continue
			}
			ch, reqs, err := incoming.Accept()
			if err != nil {
				return
			}
			for req := range reqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var wire struct{ Command string }
				if ssh.Unmarshal(req.Payload, &wire) != nil {
					return
				}
				commands <- wire.Command
				if mode == "reject" {
					_ = req.Reply(false, nil)
					_ = ch.Close()
					return
				}
				_ = req.Reply(true, nil)
				switch mode {
				case "echo", "certificate":
					b := make([]byte, 4)
					if _, err = io.ReadFull(ch, b); err == nil {
						_, _ = ch.Write(b)
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
					_ = ch.Close()
					return
				case "stderr":
					_, _ = ch.Stderr().Write(bytes.Repeat([]byte("private"), 12000))
					_, _ = io.Copy(io.Discard, ch)
					return
				default:
					_, _ = io.Copy(io.Discard, ch)
					return
				}
			}
		}
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = raw.Close()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("SSH fixture did not stop")
		}
	})
	return raw, Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), SessionKeySHA256: strings.Repeat("b", 64), HostKey: host.PublicKey(), Signer: user, ExpiresAt: time.Now().UTC().Add(time.Minute)}, commands, done
}
func waitStopped(t *testing.T, s *Session) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("failed transport reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("transport did not stop")
	}
}
func TestSessionCarriesBytesOverPinnedSSHWithFixedCommand(t *testing.T) {
	conn, r, commands, _ := fixture(t, "echo")
	s, err := Open(context.Background(), conn, r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err = s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(s, b); err != nil || string(b) != "ping" {
		t.Fatal("protocol relay", err)
	}
	if err = s.Wait(); err != nil {
		t.Fatal(err)
	}
	want := "/usr/bin/sudo -n -- /opt/ctrldb-test/.release-" + r.ReleaseSHA256 + "/ctrldb-agent run-session --stack /opt/ctrldb-test --session-key-sha256 " + r.SessionKeySHA256
	if got := <-commands; got != want {
		t.Fatal("unexpected command", got)
	}
}
func TestSessionRejectsWrongHostKeyAndLoginSigner(t *testing.T) {
	for _, fault := range []string{"host-key", "signer"} {
		t.Run(fault, func(t *testing.T) {
			conn, r, commands, _ := fixture(t, "wait")
			if fault == "host-key" {
				r.HostKey = signer(t).PublicKey()
			} else {
				r.Signer = signer(t)
			}
			if s, err := Open(context.Background(), conn, r); err == nil || s != nil {
				t.Fatal("foreign identity admitted")
			}
			select {
			case <-commands:
				t.Fatal("sent command after failed authentication")
			default:
			}
		})
	}
}
func TestSessionCancellationAndDiagnosticOverflowCloseTransport(t *testing.T) {
	for _, mode := range []string{"wait", "stderr", "reject"} {
		t.Run(mode, func(t *testing.T) {
			conn, r, _, _ := fixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s, err := Open(ctx, conn, r)
			if mode == "reject" {
				if err == nil || s != nil {
					t.Fatal("rejected exec admitted")
				}
				return
			}
			if err != nil {
				if mode == "stderr" {
					return
				}
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if mode == "wait" {
				cancel()
			}
			waitStopped(t, s)
		})
	}
}
func TestSessionRejectsUnsafeInputsBeforeSSH(t *testing.T) {
	for _, fault := range []string{"user", "stack", "release", "pin", "expired", "long", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), SessionKeySHA256: strings.Repeat("b", 64), Signer: signer(t), HostKey: signer(t).PublicKey(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
			switch fault {
			case "user":
				r.User = "root;id"
			case "stack":
				r.Stack = "/opt/ctrldb-test;id"
			case "release":
				r.ReleaseSHA256 = "$(id)"
			case "pin":
				r.SessionKeySHA256 = "x"
			case "expired":
				r.ExpiresAt = time.Now().UTC().Add(-time.Second)
			case "long":
				r.ExpiresAt = time.Now().UTC().Add(MaxConnectionLifetime + time.Minute)
			case "canceled":
				cancel()
			}
			if s, err := Open(ctx, conn, r); err == nil || s != nil {
				t.Fatal("unsafe request accepted")
			}
			b := make([]byte, 1)
			if n, err := peer.Read(b); n != 0 || err != io.EOF {
				t.Fatal("invalid input dispatched SSH bytes", n, err)
			}
		})
	}
}

func TestSessionCancellationInterruptsStalledHandshake(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), SessionKeySHA256: strings.Repeat("b", 64), Signer: signer(t), HostKey: signer(t).PublicKey(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
	result := make(chan error, 1)
	go func() {
		s, err := Open(ctx, conn, r)
		if s != nil {
			_ = s.Close()
		}
		result <- err
	}()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	if _, err := peer.Read(b); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("stalled handshake admitted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handshake did not cancel")
	}
}

func TestSessionDeadlineClosesIdleConnection(t *testing.T) {
	conn, r, _, _ := fixture(t, "wait")
	r.ExpiresAt = time.Now().UTC().Add(2 * time.Second)
	s, err := Open(context.Background(), conn, r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	waitStopped(t, s)
}

func TestSessionNegotiatesPinnedKeyWhenServerOffersOtherTypes(t *testing.T) {
	conn, r, commands, _ := fixture(t, "mixed-keys")
	session, err := Open(context.Background(), conn, r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	select {
	case <-commands:
	case <-time.After(5 * time.Second):
		t.Fatal("authenticated command not dispatched")
	}
}
