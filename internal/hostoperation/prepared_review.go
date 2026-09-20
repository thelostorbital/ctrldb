// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"time"
)

// PreparedPublicInitialization contains only the generated public certificate
// and the enrolled request with its CA hash filled in. It carries no authority.
type PreparedPublicInitialization struct {
	Schema         string  `json:"schema"`
	Request        Request `json:"request"`
	CertificatePEM []byte  `json:"certificatePEM"`
}

// VerifyPreparedInitialization binds the authenticated host's preparation to
// this exact enrolled input. Only CASHA256 may differ. The controller must still
// verify original host custody, enrollment, current approval/permissions and
// continuous ownership before signing admission. Never trust a self-hash alone.
func (v ValidatedRunnerInput) VerifyPreparedInitialization(document []byte, now time.Time) (PreparedPublicInitialization, error) {
	fail := func() (PreparedPublicInitialization, error) { return PreparedPublicInitialization{}, errPreparation }
	if len(v.data) == 0 || len(document) == 0 || len(document) > 16<<10 || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var p PreparedPublicInitialization
	if json.Unmarshal(document, &p) != nil {
		return fail()
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || p.Schema != "HostPreparedInitializationV1" || !validRequest(p.Request, now) {
		return fail()
	}
	expected := v.input.Request
	expected.CASHA256 = p.Request.CASHA256
	original, err := json.Marshal(expected)
	actual, actualErr := json.Marshal(p.Request)
	if err != nil || actualErr != nil || !bytes.Equal(original, actual) {
		return fail()
	}
	sum := sha256.Sum256(p.CertificatePEM)
	if hex.EncodeToString(sum[:]) != p.Request.CASHA256 || !validPreparedCA(p.CertificatePEM, now, v.serverLifetime) {
		return fail()
	}
	return p, nil
}

func validPreparedCA(data []byte, now time.Time, serverLifetime time.Duration) bool {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), data) {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || !cert.MaxPathLenZero || cert.MaxPathLen != 0 || cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(cert.UnhandledCriticalExtensions) != 0 || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return false
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 3072 || key.E != 65537 || cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return false
	}
	// This release's native preparation creates a one-year private root with a
	// five-minute backdate. Bound age and lifetime; do not accept an old root or
	// one that cannot cover the manifest's complete server-certificate lifetime.
	return !now.Before(cert.NotBefore) && now.Sub(cert.NotBefore) <= 10*time.Minute && cert.NotAfter.Sub(cert.NotBefore) == 365*24*time.Hour+5*time.Minute && serverLifetime > 0 && now.Add(serverLifetime).Before(cert.NotAfter)
}
