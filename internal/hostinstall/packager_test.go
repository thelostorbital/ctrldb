// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostinstall

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"
)

// This shared fixture is also rebuilt and compared byte-for-byte by the Python
// packager tests. Verify its exact canonical bytes through the actual installer.
func TestPackagerManifestUsesInstallerSignatureAndCatalogContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/packager-host.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Manifest []byte            `json:"manifest"`
		Payload  map[string][]byte `json:"payload"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	trusted := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
	if _, err := Verify(trusted, fixture.Manifest, nil, fixture.Payload); err == nil {
		t.Fatal("unsigned packaging output was installable")
	}
	digest := sha256.Sum256(fixture.Manifest)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := Verify(trusted, fixture.Manifest, signature, fixture.Payload)
	if err != nil || bundle.Version() != "0.1.1-dev" {
		t.Fatal("packager/installer mismatch", err)
	}
	fixture.Payload["ctrldb-run"] = []byte("tampered")
	if _, err := Verify(trusted, fixture.Manifest, signature, fixture.Payload); err == nil {
		t.Fatal("changed payload accepted")
	}
}
