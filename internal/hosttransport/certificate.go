// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"golang.org/x/crypto/ssh"
)

// LoginKey is an ephemeral client key held only in memory. Only its public key
// is exposed for the authenticated OS Login certificate-signing request. It
// neither imports a persistent account key nor changes an OS Login profile.
type LoginKey struct{ signer ssh.Signer }

func NewLoginKey() (*LoginKey, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errSession
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, errSession
	}
	return &LoginKey{signer}, nil
}
func (k *LoginKey) PublicKey() []byte {
	if k == nil || k.signer == nil {
		return nil
	}
	return ssh.MarshalAuthorizedKey(k.signer.PublicKey())
}

// CertificateSigner accepts one authenticated provider response. Signature
// verification here checks integrity, not CA provenance: the caller must obtain
// the certificate directly from the authorized OS Login request for the exact
// VM and service account. The VM independently verifies its trusted CA and
// resource binding. A certificate is never used as SSH server/host-key trust.
func (k *LoginKey) CertificateSigner(encoded []byte, user string, now time.Time) (ssh.Signer, error) {
	if k == nil || k.signer == nil || len(encoded) == 0 || len(encoded) > 16<<10 {
		return nil, errSession
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(encoded)
	certificate, ok := key.(*ssh.Certificate)
	if err != nil || !ok || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(certificate.Key.Marshal(), k.signer.PublicKey().Marshal()) || validateLoginCertificate(certificate, user, now) != nil {
		return nil, errSession
	}
	signer, err := ssh.NewCertSigner(certificate, k.signer)
	if err != nil {
		return nil, errSession
	}
	return signer, nil
}
func validateLoginCertificate(cert *ssh.Certificate, user string, now time.Time) error {
	if cert == nil || now.IsZero() || now.Unix() < 0 || !userPattern.MatchString(user) || cert.CertType != ssh.UserCert || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore <= cert.ValidAfter || cert.ValidBefore-cert.ValidAfter > uint64((5*time.Minute)/time.Second) || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != user || len(cert.CriticalOptions) != 0 || cert.SignatureKey == nil || cert.Signature == nil {
		return errSession
	}
	checker := ssh.CertChecker{Clock: func() time.Time { return now }}
	if checker.CheckCert(user, cert) != nil {
		return errSession
	}
	return nil
}
