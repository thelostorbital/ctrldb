// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/netip"
	"time"
)

// The same pinned certificate shape is required during installation and boot.
// Returns public leaf identity and the earlier CA/leaf expiry, never key bytes.
func checkMongoCertificate(caPEM, serverPEM []byte, memberDNS string, address netip.Addr, now, validAfter time.Time) (string, time.Time, error) {
	if now.IsZero() || validAfter.Before(now) || !address.Is4() || !address.IsPrivate() || len(caPEM) == 0 || len(caPEM) > 16<<10 {
		return "", time.Time{}, errMongoInputs
	}
	caBlock, rest := pem.Decode(caPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" || len(caBlock.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(caBlock), caPEM) {
		return "", time.Time{}, errMongoInputs
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.CheckSignatureFrom(ca) != nil || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || !validAfter.Before(ca.NotAfter) {
		return "", time.Time{}, errMongoInputs
	}
	material := serverPEM
	if len(material) == 0 || len(material) > 32<<10 {
		return "", time.Time{}, errMongoInputs
	}
	certBlock, rest := pem.Decode(material)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(certBlock.Headers) != 0 {
		return "", time.Time{}, errMongoInputs
	}
	keyBlock, trailing := pem.Decode(rest)
	if keyBlock == nil || keyBlock.Type != "RSA PRIVATE KEY" || len(keyBlock.Headers) != 0 || len(trailing) != 0 || !bytes.Equal(append(pem.EncodeToMemory(certBlock), pem.EncodeToMemory(keyBlock)...), material) {
		return "", time.Time{}, errMongoInputs
	}
	pair, err := tls.X509KeyPair(material, material)
	if err != nil || len(pair.Certificate) != 1 {
		return "", time.Time{}, errMongoInputs
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 3072 || key.Validate() != nil {
		return "", time.Time{}, errMongoInputs
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.IsCA || !cert.BasicConstraintsValid || !cert.NotAfter.After(validAfter) || cert.NotAfter.Sub(now) > 90*24*time.Hour || cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment || len(cert.DNSNames) != 1 || cert.DNSNames[0] != memberDNS || len(cert.IPAddresses) != 2 || len(cert.IPAddresses[0]) != net.IPv4len || len(cert.IPAddresses[1]) != net.IPv4len || !cert.IPAddresses[0].Equal(net.IP(address.AsSlice())) || !cert.IPAddresses[1].Equal(net.IPv4(127, 0, 0, 1)) || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 || len(cert.UnknownExtKeyUsage) != 0 || len(cert.ExtKeyUsage) != 2 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth {
		return "", time.Time{}, errMongoInputs
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, DNSName: memberDNS, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return "", time.Time{}, errMongoInputs
	}

	fingerprint := sha256.Sum256(cert.Raw)
	expires := cert.NotAfter
	if ca.NotAfter.Before(expires) {
		expires = ca.NotAfter
	}
	return hex.EncodeToString(fingerprint[:]), expires, nil
}
