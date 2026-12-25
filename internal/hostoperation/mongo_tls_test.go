// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestMongoTLSRequiresChainNameAndExactLeaf(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := host.NewAuthority(now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	material, err := authority.IssueServer("db.example.internal", netip.MustParseAddr("10.20.0.2"), now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(material.CopyBytes(), material.CopyBytes())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(pair.Certificate[0])
	fingerprint := hex.EncodeToString(digest[:])
	for _, fault := range []string{"none", "private IP", "pin", "name", "chain", "expired", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			name, pin := "127.0.0.1", fingerprint
			if fault == "private IP" {
				name = "10.20.0.2"
			}
			if fault == "name" {
				name = "10.20.0.3"
			}
			if fault == "pin" {
				pin = strings.Repeat("a", 64)
			}
			config, err := mongoTLSConfig(authority.CertificatePEM(), pin, name)
			if err != nil {
				t.Fatal(err)
			}
			if config.InsecureSkipVerify || config.MinVersion < tls.VersionTLS12 {
				t.Fatal("TLS verification weakened")
			}
			if fault == "chain" {
				config.RootCAs = x509.NewCertPool()
			}
			if fault == "expired" {
				config.Time = func() time.Time { return now.Add(25 * time.Hour) }
			}
			left, right := net.Pipe()
			defer func() { _ = left.Close(); _ = right.Close() }()
			server := tls.Server(left, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
			client := tls.Client(right, config)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(ctx) }()
			err = client.HandshakeContext(ctx)
			_ = right.Close()
			serverErr := <-done
			good := fault == "none" || fault == "private IP"
			if good {
				if err != nil || serverErr != nil {
					t.Fatal("approved TLS handshake failed", err, serverErr)
				}
			} else if err == nil {
				t.Fatal("unapproved TLS peer accepted")
			}
		})
	}
}
func TestMongoTLSRefusesPublicProbeBeforeDial(t *testing.T) {
	if probeMongoTLS(context.Background(), netip.MustParseAddr("192.0.2.1"), &tls.Config{}) == nil {
		t.Fatal("public target accepted")
	}
	if _, err := mongoTLSConfig([]byte("invalid"), strings.Repeat("a", 64), "127.0.0.1"); err == nil {
		t.Fatal("invalid trust material accepted")
	}
}

func TestMongoListenerWaitIsBoundedAndDoesNotRedialAfterConnection(t *testing.T) {
	for _, mode := range []string{"becomes available", "deadline", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
			defer cancel()
			if mode == "cancelled" {
				cancel()
			}
			calls := 0
			left, right := net.Pipe()
			defer func() { _ = left.Close(); _ = right.Close() }()
			conn, err := waitMongoListener(ctx, "127.0.0.1:27017", func(current context.Context, network, target string) (net.Conn, error) {
				calls++
				if network != "tcp" || target != "127.0.0.1:27017" || current != ctx {
					t.Fatal("dial parameters changed")
				}
				if mode == "becomes available" && calls == 2 {
					return left, nil
				}
				return nil, errors.New("synthetic connection refusal")
			})
			if mode == "becomes available" {
				if err != nil || conn != left || calls != 2 {
					t.Fatal("listener polling did not stop at first connection")
				}
			} else if err == nil || conn != nil || (mode == "cancelled" && calls != 0) || calls > 4 {
				t.Fatal("listener polling exceeded its context")
			}
		})
	}
}
