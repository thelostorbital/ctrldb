// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestPreparedReviewBindsEnrollmentAndRejectsUntrustedChanges(t *testing.T) {
	_, raw, _, _, _ := enrollmentFixture(t)
	var enrollment SessionEnrollmentInput
	if json.Unmarshal(raw, &enrollment) != nil {
		t.Fatal("fixture")
	}
	now := time.Now().UTC()
	input, err := ParseRunnerInput(enrollment.RunnerInput, now)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := input.Prepare(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prepared.Close() }()
	request, _ := prepared.Request()
	ca, _ := prepared.CertificatePEM()
	original, _ := json.Marshal(PreparedPublicInitialization{"HostPreparedInitializationV1", request, ca})
	for _, fault := range []string{"valid", "schema", "operation", "instance", "project", "plan", "manifest", "scripts", "expiry", "key", "CA hash", "CA bytes", "private block", "unknown", "duplicate", "trailing", "oversized", "expired", "zero input", "non-UTC"} {
		t.Run(fault, func(t *testing.T) {
			var p PreparedPublicInitialization
			if json.Unmarshal(original, &p) != nil {
				t.Fatal("fixture")
			}
			at := now
			candidate := input
			switch fault {
			case "schema":
				p.Schema = "HostPreparedInitializationV2"
			case "operation":
				p.Request.OperationID = "op-ffffffffffffffff"
			case "instance":
				p.Request.InstanceID = "98765"
			case "project":
				p.Request.Project = "other-project"
			case "plan":
				p.Request.PlanSHA256 = strings.Repeat("f", 64)
			case "manifest":
				p.Request.ManifestSHA256 = strings.Repeat("f", 64)
			case "scripts":
				p.Request.Scripts = p.Request.Scripts[:1]
			case "expiry":
				p.Request.ExpiresAt = p.Request.ExpiresAt.Add(-time.Second)
			case "key":
				p.Request.EscrowControllerKeySHA256 = strings.Repeat("f", 64)
			case "CA hash":
				p.Request.CASHA256 = strings.Repeat("f", 64)
			case "CA bytes":
				p.CertificatePEM = []byte("invalid")
				sum := sha256.Sum256(p.CertificatePEM)
				p.Request.CASHA256 = hex.EncodeToString(sum[:])
			case "private block":
				p.CertificatePEM = append(p.CertificatePEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})...)
				sum := sha256.Sum256(p.CertificatePEM)
				p.Request.CASHA256 = hex.EncodeToString(sum[:])
			case "expired":
				at = p.Request.ExpiresAt
			case "zero input":
				candidate = ValidatedRunnerInput{}
			case "non-UTC":
				at = now.In(time.FixedZone("other", 0))
			}
			data, _ := json.Marshal(p)
			switch fault {
			case "unknown":
				data = append([]byte(`{"unknown":true,`), data[1:]...)
			case "duplicate":
				data = append([]byte(`{"schema":"HostPreparedInitializationV1",`), data[1:]...)
			case "trailing":
				data = append(data, ' ')
			case "oversized":
				data = make([]byte, (16<<10)+1)
			}
			got, err := candidate.VerifyPreparedInitialization(data, at)
			if fault != "valid" {
				if err == nil || got.Schema != "" {
					t.Fatal("untrusted preparation accepted")
				}
				return
			}
			if err != nil || !bytes.Equal(got.CertificatePEM, ca) || got.Request.CASHA256 != request.CASHA256 {
				t.Fatal("valid preparation refused", err)
			}
			got.Request.Scripts[0] = "changed"
			got.CertificatePEM[0] = '!'
			again, err := candidate.VerifyPreparedInitialization(data, at)
			if err != nil || again.Request.Scripts[0] == "changed" || again.CertificatePEM[0] == '!' {
				t.Fatal("review aliases caller data")
			}
		})
	}
}

func TestPreparedCARequiresCurrentSupportedSelfSignedRoot(t *testing.T) {
	prepared, now := preparationFixture(t)
	data, _ := prepared.CertificatePEM()
	block, _ := pem.Decode(data)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"valid", "non-CA", "path length", "usage", "expired", "future", "old", "lifetime", "critical extension", "signature", "PEM prefix"} {
		t.Run(fault, func(t *testing.T) {
			cert := *certificate
			cert.PublicKey = &key.PublicKey
			switch fault {
			case "non-CA":
				cert.IsCA = false
				cert.MaxPathLenZero = false
				cert.MaxPathLen = -1
			case "path length":
				cert.MaxPathLenZero = false
				cert.MaxPathLen = 1
			case "usage":
				cert.KeyUsage = x509.KeyUsageDigitalSignature
			case "expired":
				cert.NotAfter = now.Add(-time.Second)
			case "future":
				cert.NotBefore = now.Add(time.Minute)
			case "old":
				cert.NotBefore = now.Add(-time.Hour)
				cert.NotAfter = cert.NotBefore.Add(365*24*time.Hour + 5*time.Minute)
			case "lifetime":
				cert.NotAfter = cert.NotAfter.Add(time.Hour)
			case "critical extension":
				cert.ExtraExtensions = append(cert.ExtraExtensions, cert.Extensions[0])
				cert.ExtraExtensions[0].Id = []int{1, 2, 3, 4}
				cert.ExtraExtensions[0].Critical = true
			}
			der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "signature" {
				der[len(der)-1] ^= 1
			}
			encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			if fault == "PEM prefix" {
				encoded = append([]byte("ignored prefix\n"), encoded...)
			}
			if validPreparedCA(encoded, now, 30*24*time.Hour) != (fault == "valid") {
				t.Fatal("unexpected CA review", fault)
			}
		})
	}
}
