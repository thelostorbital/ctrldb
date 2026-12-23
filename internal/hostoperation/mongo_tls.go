// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type mongoTLSReceipt struct {
	CertificateSHA256 string    `json:"certificateSHA256"`
	PrivateIP         string    `json:"privateIP"`
	LoopbackVerified  bool      `json:"loopbackVerified"`
	PrivateIPVerified bool      `json:"privateIPVerified"`
	ObservedAt        time.Time `json:"observedAt"`
}

// Caller holds the claim lock. The targets and trust material come only from
// the original staged inputs. No DNS lookup, ambient proxy or public target is
// involved; this does not prove application-side VPC/firewall connectivity.
func (s *StagedMongoInputs) verifyTLSLocked(ctx context.Context) (mongoTLSReceipt, error) {
	if s == nil || s.inputs == nil || ctx == nil || s.verifyLocked(ctx, walltime.Now(), true) != nil {
		return mongoTLSReceipt{}, errMongoInputs
	}
	file, err := s.inputs.claim.root.Open("tls/mongod/ca.pem")
	if err != nil {
		return mongoTLSReceipt{}, errMongoInputs
	}
	ca, readErr := io.ReadAll(io.LimitReader(file, (16<<10)+1))
	closeErr := file.Close()
	sum := sha256.Sum256(ca)
	if readErr != nil || closeErr != nil || len(ca) > 16<<10 || hex.EncodeToString(sum[:]) != s.inputs.claim.record.Request.CASHA256 {
		return mongoTLSReceipt{}, errMongoInputs
	}
	for _, address := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), s.address} {
		config, err := mongoTLSConfig(ca, s.certificate, address.String())
		if err != nil || probeMongoTLS(ctx, address, config) != nil {
			return mongoTLSReceipt{}, errMongoInputs
		}
	}
	if s.verifyLocked(ctx, walltime.Now(), true) != nil {
		return mongoTLSReceipt{}, errMongoInputs
	}
	return mongoTLSReceipt{s.certificate, s.address.String(), true, true, walltime.Now()}, nil
}
func mongoTLSConfig(ca []byte, certificate, serverName string) (*tls.Config, error) {
	if !validImageDigest("sha256:" + certificate) {
		return nil, errMongoInputs
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errMongoInputs
	}
	return &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
				return errMongoInputs
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != certificate {
				return errMongoInputs
			}
			return nil
		},
	}, nil
}
func probeMongoTLS(ctx context.Context, address netip.Addr, config *tls.Config) error {
	if ctx == nil || !address.Is4() || (!address.IsPrivate() && address != netip.MustParseAddr("127.0.0.1")) || config == nil {
		return errMongoInputs
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := waitMongoListener(ctx, net.JoinHostPort(address.String(), "27017"), (&net.Dialer{Timeout: time.Second}).DialContext)
	if err != nil {
		return errMongoInputs
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errMongoInputs
	}
	client := tls.Client(conn, config)
	if client.HandshakeContext(ctx) != nil {
		return errMongoInputs
	}
	// Close the transport directly: no application protocol or unbounded TLS
	// close-notify exchange is needed to prove this completed handshake.
	if conn.Close() != nil {
		return errMongoInputs
	}
	return nil
}

// Only TCP connection failures are polled during the short startup window.
// A completed connection with a TLS validation failure is never retried.
func waitMongoListener(ctx context.Context, target string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	for {
		if ctx.Err() != nil {
			return nil, errMongoInputs
		}
		conn, err := dial(ctx, "tcp", target)
		if err == nil {
			return conn, nil
		}
		if conn != nil {
			_ = conn.Close()
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errMongoInputs
		case <-timer.C:
		}
	}
}
