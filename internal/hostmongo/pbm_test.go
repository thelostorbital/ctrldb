// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestObserverOptionsPinPrivateTransportAndCredentials(t *testing.T) {
	now := time.Now().UTC()
	ca, err := host.NewAuthority(now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{"example", "db.example.internal"}
	opts, err := clientOptions(id, ca.CertificatePEM(), password, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Hosts) != 1 || opts.Hosts[0] != "127.0.0.1:27017" || opts.Direct == nil || !*opts.Direct || opts.ReplicaSet == nil || *opts.ReplicaSet != id.ReplicaSet || opts.Auth == nil || opts.Auth.AuthMechanism != "SCRAM-SHA-256" || opts.Auth.AuthSource != "admin" || opts.Auth.Username != "pbmUser" || opts.Auth.Password != string(password.CopyBytes()) || !opts.Auth.PasswordSet {
		t.Fatal("fixed identity or authentication changed")
	}
	if opts.TLSConfig == nil || opts.TLSConfig.InsecureSkipVerify || opts.TLSConfig.ServerName != "127.0.0.1" || opts.TLSConfig.MinVersion != tls.VersionTLS12 || opts.TLSConfig.RootCAs == nil {
		t.Fatal("TLS verification weakened")
	}
	if *opts.RetryReads || *opts.RetryWrites || *opts.MaxAdaptiveRetries != 0 || *opts.MaxPoolSize != 1 || *opts.MaxConnecting != 1 || *opts.ConnectTimeout != 5*time.Second || *opts.ServerSelectionTimeout != 5*time.Second || *opts.Timeout != 5*time.Second {
		t.Fatal("connection/retry bounds changed")
	}
	if d, ok := opts.Dialer.(fixedDialer); !ok || d.endpoint != "127.0.0.1:27017" {
		t.Fatal("unrestricted dialer")
	}
	if _, ok := opts.LoggerOptions.Sink.(discardLog); !ok {
		t.Fatal("driver logging can expose provider errors")
	}
	for _, fault := range []string{"missing credential", "invalid CA", "multiple CA", "expired CA", "replica", "DNS", "IP"} {
		identity, certificate, secret, clock := id, ca.CertificatePEM(), password, now
		switch fault {
		case "missing credential":
			secret = host.Secret{}
		case "invalid CA":
			certificate = []byte("not a CA")
		case "multiple CA":
			certificate = append(certificate, certificate...)
		case "expired CA":
			clock = now.Add(48 * time.Hour)
		case "replica":
			identity.ReplicaSet = "bad/replica"
		case "DNS":
			identity.MemberDNS = "DB.example.internal"
		case "IP":
			identity.MemberDNS = "127.0.0.1"
		}
		if _, err := clientOptions(identity, certificate, secret, clock); err == nil {
			t.Fatal("invalid connection material accepted", fault)
		}
	}
}

func TestObserverTLSRejectsWrongAuthorityAndServerIdentity(t *testing.T) {
	now := time.Now().UTC()
	id := Identity{"example", "db.example.internal"}
	ca, err := host.NewAuthority(now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, err := host.NewAuthority(now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer(id.MemberDNS, netip.MustParseAddr("10.20.0.2"), now, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	key, err := tls.X509KeyPair(server.CopyBytes(), server.CopyBytes())
	if err != nil {
		t.Fatal("test certificate invalid")
	}
	for _, fault := range []string{"none", "wrong CA", "wrong name"} {
		t.Run(fault, func(t *testing.T) {
			trust := ca.CertificatePEM()
			if fault == "wrong CA" {
				trust = other.CertificatePEM()
			}
			opts, err := clientOptions(id, trust, password, now)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "wrong name" {
				opts.TLSConfig.ServerName = "other.example.internal"
			}
			left, right := net.Pipe()
			defer func() { _ = left.Close() }()
			defer func() { _ = right.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				connection := tls.Server(right, &tls.Config{Certificates: []tls.Certificate{key}, MinVersion: tls.VersionTLS12})
				done <- connection.HandshakeContext(ctx)
			}()
			err = tls.Client(left, opts.TLSConfig).HandshakeContext(ctx)
			cancel()
			_ = left.Close()
			_ = right.Close()
			<-done
			if (err == nil) != (fault == "none") {
				t.Fatal("TLS peer validation mismatch")
			}
		})
	}
}

func TestObserverDialerCannotEscapeLoopbackOrUseCancelledContext(t *testing.T) {
	for _, target := range []string{"localhost:27017", "127.0.0.1:27018", "10.20.0.2:27017", "[::1]:27017", "db.example.internal:27017"} {
		if conn, err := (fixedDialer{"127.0.0.1:27017"}).DialContext(context.Background(), "tcp", target); err == nil || conn != nil {
			t.Fatal("unapproved destination admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, err := (fixedDialer{"127.0.0.1:27017"}).DialContext(ctx, "tcp", "127.0.0.1:27017"); !errors.Is(err, errObservation) || conn != nil {
		t.Fatal("cancelled dial not refused")
	}
	if _, err := ObservePBM(ctx, Identity{}, nil, host.Secret{}); !errors.Is(err, errObservation) {
		t.Fatal("cancelled observation not refused")
	}
}
