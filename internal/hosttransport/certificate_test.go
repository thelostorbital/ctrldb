// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signedLogin(t *testing.T, key *LoginKey, modify func(*ssh.Certificate), now time.Time) []byte {
	t.Helper()
	cert := &ssh.Certificate{Key: key.signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"operator"}, ValidAfter: uint64(now.Unix() - 1), ValidBefore: uint64(now.Unix() + 299)}
	if modify != nil {
		modify(cert)
	}
	ca := signer(t)
	if len(cert.ValidPrincipals) == 0 {
		signWithoutPrincipals(t, cert, ca)
	} else if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

// signWithoutPrincipals signs a certificate valid for every user, which
// SignCert refuses to create since golang.org/x/crypto 0.60. Another issuer
// still could, so the login must refuse a correctly signed one.
func signWithoutPrincipals(t *testing.T, cert *ssh.Certificate, ca ssh.Signer) {
	t.Helper()
	cert.Nonce = make([]byte, 32)
	if _, err := rand.Read(cert.Nonce); err != nil {
		t.Fatal(err)
	}
	cert.SignatureKey, cert.Signature = ca.PublicKey(), nil
	unsigned := cert.Marshal()
	// The signed bytes end before the empty signature's length field.
	signature, err := ca.Sign(rand.Reader, unsigned[:len(unsigned)-4])
	if err != nil {
		t.Fatal(err)
	}
	cert.Signature = signature
}
func TestEphemeralLoginKeyAcceptsBoundShortLivedCertificate(t *testing.T) {
	key, err := NewLoginKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewLoginKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(key.PublicKey(), other.PublicKey()) || !bytes.HasPrefix(key.PublicKey(), []byte("ssh-ed25519 ")) {
		t.Fatal("invalid ephemeral identity")
	}
	now := time.Now().UTC()
	raw := signedLogin(t, key, nil, now)
	bound, err := key.CertificateSigner(raw, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("synthetic SSH authentication transcript")
	signature, err := bound.Sign(rand.Reader, data)
	if err != nil || bound.PublicKey().Verify(data, signature) != nil {
		t.Fatal("certificate signer did not retain matching private key", err)
	}
	if _, err = other.CertificateSigner(raw, "operator", now); err == nil {
		t.Fatal("foreign private key admitted")
	}
}
func TestLoginCertificateRejectsInvalidAuthorizationWindowsAndPrincipals(t *testing.T) {
	key, err := NewLoginKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	faults := map[string]func(*ssh.Certificate){
		"host certificate": func(c *ssh.Certificate) { c.CertType = ssh.HostCert },
		"expired":          func(c *ssh.Certificate) { c.ValidAfter = uint64(now.Unix() - 301); c.ValidBefore = uint64(now.Unix()) },
		"future": func(c *ssh.Certificate) {
			c.ValidAfter = uint64(now.Unix() + 10)
			c.ValidBefore = uint64(now.Unix() + 100)
		},
		"unbounded":           func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity },
		"long":                func(c *ssh.Certificate) { c.ValidBefore = c.ValidAfter + 301 },
		"wildcard principal":  func(c *ssh.Certificate) { c.ValidPrincipals = nil },
		"foreign principal":   func(c *ssh.Certificate) { c.ValidPrincipals = []string{"other"} },
		"multiple principals": func(c *ssh.Certificate) { c.ValidPrincipals = []string{"operator", "other"} },
		"critical option":     func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "other"} },
	}
	for name, modify := range faults {
		t.Run(name, func(t *testing.T) {
			if _, err := key.CertificateSigner(signedLogin(t, key, modify, now), "operator", now); err == nil {
				t.Fatal("invalid certificate admitted")
			}
		})
	}
	good := signedLogin(t, key, nil, now)
	for _, raw := range [][]byte{nil, key.PublicKey(), append(bytes.Clone(good), good...), append([]byte("restrict "), good...), bytes.Repeat([]byte("x"), 16385)} {
		if _, err = key.CertificateSigner(raw, "operator", now); err == nil {
			t.Fatal("invalid certificate encoding admitted")
		}
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(good)
	if err != nil {
		t.Fatal(err)
	}
	cert := parsed.(*ssh.Certificate)
	cert.Signature.Blob[0] ^= 1
	if _, err = key.CertificateSigner(ssh.MarshalAuthorizedKey(cert), "operator", now); err == nil {
		t.Fatal("corrupt signature admitted")
	}
}
func TestOpenRechecksCertificateBeforeSendingSSHBytes(t *testing.T) {
	key, err := NewLoginKey()
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-10 * time.Minute)
	signed, err := key.CertificateSigner(signedLogin(t, key, nil, past), "operator", past)
	if err != nil {
		t.Fatal(err)
	}
	conn, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	request := Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), SessionKeySHA256: strings.Repeat("b", 64), HostKey: signer(t).PublicKey(), Signer: signed, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	if s, err := Open(context.Background(), conn, request); err == nil || s != nil {
		t.Fatal("expired certificate dispatched SSH")
	}
	b := make([]byte, 1)
	if n, _ := peer.Read(b); n != 0 {
		t.Fatal("expired credential sent handshake bytes")
	}
}

func TestCertificateAuthenticatesRealSSHSession(t *testing.T) {
	conn, request, commands, _ := fixture(t, "certificate")
	session, err := Open(context.Background(), conn, request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	if _, err = session.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(session, b); err != nil || string(b) != "ping" {
		t.Fatal("certificate-authenticated relay", err)
	}
	if err = session.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(<-commands, "/ctrldb-agent run-session --stack /opt/ctrldb-test ") {
		t.Fatal("wrong certificate-authenticated command")
	}
}
