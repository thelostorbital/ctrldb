// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostinstall

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

// scripts/assemble-host-release.py wrote this archive from the shared packager
// fixture and a throwaway test key (only its public half is kept). The Python
// tests rebuild it byte for byte; here the real installer reader must accept it.
func TestAssembledReleaseArchiveIsInstallable(t *testing.T) {
	archive, err := os.ReadFile("testdata/packager-host-signed.tar")
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("testdata/packager-host-public-key.txt")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ReadArchive(context.Background(), key, bytes.NewReader(archive))
	if err != nil {
		t.Fatal("assembled archive rejected:", err)
	}
	if bundle.Version() != "0.1.1-dev" || bundle.Digest() != "275f8a84aa6154a030f386a210fbcb7cfe57094d629e5a61b9416a4af68973aa" {
		t.Fatal("assembled archive identity changed", bundle.Version(), bundle.Digest())
	}
	if _, files := bundle.VerificationMetadata(); files != 6 {
		t.Fatal("unexpected payload file count", files)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	foreign := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
	if _, err := ReadArchive(context.Background(), foreign, bytes.NewReader(archive)); err == nil {
		t.Fatal("archive accepted with a different release key")
	}
	// The packager's gzip output and tar record padding are not installer input.
	var zipped bytes.Buffer
	writer := gzip.NewWriter(&zipped)
	if _, err := writer.Write(archive); err != nil || writer.Close() != nil {
		t.Fatal("gzip fixture failed")
	}
	for name, variant := range map[string][]byte{
		"gzip":           zipped.Bytes(),
		"record-padding": append(append([]byte(nil), archive...), make([]byte, 512)...),
		"truncated":      archive[:len(archive)-512],
	} {
		if _, err := ReadArchive(context.Background(), key, bytes.NewReader(variant)); err == nil {
			t.Fatal("installer accepted", name)
		}
	}
}
