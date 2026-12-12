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
	return v.verifyPreparedInitialization(document, now, now)
}

// PreparedInitializationReview retains an initially fresh preparation for one
// enrolled session. It is review data only, never execution or ownership authority.
// Its private fields prevent reconstruction from saved public receipts.
type PreparedInitializationReview struct {
	input, document []byte
	observedAt      time.Time
}

func (v ValidatedRunnerInput) ReviewPreparedInitialization(document []byte, now time.Time) (PreparedInitializationReview, error) {
	if len(document) == 0 || len(document) > 16<<10 {
		return PreparedInitializationReview{}, errPreparation
	}
	document = bytes.Clone(document)
	if _, err := v.VerifyPreparedInitialization(document, now); err != nil {
		return PreparedInitializationReview{}, err
	}
	return PreparedInitializationReview{bytes.Clone(v.data), document, now}, nil
}

// Revalidate requires the exact originally reviewed input and preparation. CA
// creation freshness is evaluated at the original review; request expiry and
// certificate validity remain current. Callers must independently revalidate
// authorization, original custody and uninterrupted ownership on every call.
func (r PreparedInitializationReview) Revalidate(v ValidatedRunnerInput, document []byte, now time.Time) (PreparedPublicInitialization, error) {
	if r.observedAt.IsZero() || now.Before(r.observedAt) || !bytes.Equal(r.input, v.data) || !bytes.Equal(r.document, document) {
		return PreparedPublicInitialization{}, errPreparation
	}
	return v.verifyPreparedInitialization(r.document, now, r.observedAt)
}

func (v ValidatedRunnerInput) verifyPreparedInitialization(document []byte, now, preparedAt time.Time) (PreparedPublicInitialization, error) {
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
	if hex.EncodeToString(sum[:]) != p.Request.CASHA256 || !validPreparedCAAt(p.CertificatePEM, now, preparedAt, v.serverLifetime) {
		return fail()
	}
	return p, nil
}

func validPreparedCA(data []byte, now time.Time, serverLifetime time.Duration) bool {
	return validPreparedCAAt(data, now, now, serverLifetime)
}

func validPreparedCAAt(data []byte, now, preparedAt time.Time, serverLifetime time.Duration) bool {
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
	return !preparedAt.Before(cert.NotBefore) && preparedAt.Sub(cert.NotBefore) <= 10*time.Minute && !now.Before(preparedAt) && cert.NotAfter.Sub(cert.NotBefore) == 365*24*time.Hour+5*time.Minute && serverLifetime > 0 && now.Add(serverLifetime).Before(cert.NotAfter)
}
