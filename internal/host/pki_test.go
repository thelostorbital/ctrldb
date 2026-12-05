package host

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPrivateCertificateHandshakeAndRejections(t *testing.T) {
	now := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	authority, err := NewAuthority(now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	material, err := authority.IssueServer("db.example.internal", netip.MustParseAddr("10.20.30.10"), now, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(material.CopyBytes(), material.CopyBytes())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CertificatePEM()) {
		t.Fatal("missing CA")
	}
	for _, tc := range []struct {
		name, server  string
		at            time.Time
		trusted, want bool
	}{
		{"dns", "db.example.internal", now, true, true},
		{"private IP", "10.20.30.10", now, true, true},
		{"wrong DNS", "other.example.internal", now, true, false},
		{"local administration", "127.0.0.1", now, true, true},
		{"unlisted address", "10.20.30.11", now, true, false},
		{"untrusted CA", "db.example.internal", now, false, false},
		{"expired", "db.example.internal", now.Add(31 * 24 * time.Hour), true, false},
		{"not yet valid", "db.example.internal", now.Add(-time.Hour), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer func() { _ = left.Close() }()
			defer func() { _ = right.Close() }()
			pool := roots
			if !tc.trusted {
				pool = x509.NewCertPool()
			}
			server := tls.Server(left, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, Time: func() time.Time { return tc.at }})
			client := tls.Client(right, &tls.Config{RootCAs: pool, ServerName: tc.server, MinVersion: tls.VersionTLS12, Time: func() time.Time { return tc.at }})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(ctx) }()
			err := client.HandshakeContext(ctx)
			_ = right.Close()
			serverErr := <-done
			if (err == nil) != tc.want {
				t.Fatalf("handshake success=%v want=%v", err == nil, tc.want)
			}
			if tc.want && serverErr != nil {
				t.Fatal(serverErr)
			}
		})
	}
	block, _ := pem.Decode(material.CopyBytes())
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 2 {
		t.Fatal("unexpected identity or signing authority")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("replica TLS client usage missing", err)
	}
	renewed, err := authority.IssueServer("db.example.internal", netip.MustParseAddr("10.20.30.10"), now.Add(time.Hour), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nextBlock, _ := pem.Decode(renewed.CopyBytes())
	next, _ := x509.ParseCertificate(nextBlock.Bytes)
	if leaf.SerialNumber.Cmp(next.SerialNumber) == 0 || string(leaf.RawSubjectPublicKeyInfo) == string(next.RawSubjectPublicKeyInfo) {
		t.Fatal("renewal reused serial or private key")
	}
	for _, name := range []string{"*.example.internal", "UPPER.example.internal", "db.example.internal.", "127.0.0.1", "db\n.example.internal", "-db.example.internal"} {
		if _, err := authority.IssueServer(name, netip.MustParseAddr("10.20.30.10"), now, time.Hour); err == nil {
			t.Fatal("accepted invalid name")
		}
	}
	for _, address := range []string{"8.8.8.8", "127.0.0.1", "::ffff:10.20.30.10", "fd00::1"} {
		if _, err := authority.IssueServer("db.example.internal", netip.MustParseAddr(address), now, time.Hour); err == nil {
			t.Fatal("accepted unsupported address")
		}
	}
	for _, duration := range []time.Duration{0, time.Minute, 91 * 24 * time.Hour} {
		if _, err := authority.IssueServer("db.example.internal", netip.MustParseAddr("10.20.30.10"), now, duration); err == nil {
			t.Fatal("accepted invalid lifetime")
		}
	}
	if _, err := authority.IssueServer("db.example.internal", netip.MustParseAddr("10.20.30.10"), now.Add(364*24*time.Hour), 48*time.Hour); err == nil {
		t.Fatal("leaf outlived CA")
	}
	for _, value := range []any{authority, material, authority.EscrowKey()} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("secret serialization accepted")
		}
		if text := fmt.Sprintf("%v %+v %#v", value, value, value); strings.Contains(text, "BEGIN") || strings.Contains(text, "data:") || strings.Contains(text, "key:") {
			t.Fatal("secret diagnostic exposure")
		}
	}
	copied := material.CopyBytes()
	copied[0] = 0
	if material.CopyBytes()[0] == 0 {
		t.Fatal("secret copy aliases storage")
	}
	caKey := authority.EscrowKey().CopyBytes()
	if strings.Contains(string(material.CopyBytes()), string(caKey)) {
		t.Fatal("CA key leaked into host certificate")
	}
}

func TestReplicaKeyAndInvalidAuthority(t *testing.T) {
	key, err := NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(key.CopyBytes()))
	if err != nil || len(raw) != 96 {
		t.Fatal("invalid replica key")
	}
	another, err := NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(key.CopyBytes()) == string(another.CopyBytes()) {
		t.Fatal("replica keys reused")
	}
	if _, err := NewAuthority(time.Time{}, 24*time.Hour); err == nil {
		t.Fatal("zero clock accepted")
	}
	if _, err := NewAuthority(time.Now(), 6*365*24*time.Hour); err == nil {
		t.Fatal("unbounded CA accepted")
	}
	if _, err := (Authority{}).IssueServer("db.example.internal", netip.MustParseAddr("10.20.30.10"), time.Now(), time.Hour); err == nil {
		t.Fatal("empty authority accepted")
	}
}

func TestSecretFormattingProtectsEveryDiagnosticVerb(t *testing.T) {
	secret := newSecret([]byte("sentinel-secret"))
	for _, format := range []string{"%d", "%f", "%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%p"} {
		text := fmt.Sprintf(format, secret)
		if format == "%p" {
			if !regexp.MustCompile(`^%!p\(host.Secret=\{0x[0-9a-f]+\}\)$`).MatchString(text) {
				t.Fatal("pointer formatting exposed more than a closure address")
			}
		} else if !strings.Contains(text, "[REDACTED]") {
			t.Fatalf("unsafe formatting verb %s", format)
		}
	}
}

func TestDatabasePasswordsMatchSecureHostTransport(t *testing.T) {
	first, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	if len(first.CopyBytes()) != 43 || string(first.CopyBytes()) == string(second.CopyBytes()) {
		t.Fatal("invalid or reused password")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(string(first.CopyBytes()))
	if err != nil || len(decoded) != 32 {
		t.Fatal("password entropy encoding invalid")
	}
	for _, format := range []string{"%d", "%f", "%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		if text := fmt.Sprintf(format, Authority{}); text != "[PRIVATE AUTHORITY]" {
			t.Fatalf("unsafe authority formatting verb %s", format)
		}
	}
}
