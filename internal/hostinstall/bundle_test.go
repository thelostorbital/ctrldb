// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"testing"
)

type signedFixture struct {
	key                         *ecdsa.PrivateKey
	public, manifest, signature []byte
	payload                     map[string][]byte
}

func fixture(t *testing.T) signedFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string][]byte{"ctrldb-agent": []byte("synthetic agent " + key.X.Text(16)), "ctrldb-run": []byte("synthetic runner"), "scripts/mdb-inspect.js": []byte("synthetic script")}
	names := []string{"ctrldb-agent", "ctrldb-run", "scripts/mdb-inspect.js"}
	var catalog strings.Builder
	for _, name := range names {
		hash := sha256.Sum256(payload[name])
		_, _ = fmt.Fprintf(&catalog, "%x  %s\n", hash, name)
	}
	payload["AGENT-CHECKSUMS.txt"] = []byte(catalog.String())
	names = append(names, "AGENT-CHECKSUMS.txt")
	sort.Strings(names)
	document := Manifest{Schema: "HostReleaseV1", Version: "0.1.1-dev", Platform: "linux/amd64"}
	for _, name := range names {
		hash := sha256.Sum256(payload[name])
		mode := uint32(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		document.Files = append(document.Files, File{name, hex.EncodeToString(hash[:]), mode})
	}
	manifest, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	f := signedFixture{key: key, public: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), manifest: manifest, payload: payload}
	f.sign(t)
	return f
}
func (f *signedFixture) sign(t *testing.T) {
	t.Helper()
	hash := sha256.Sum256(f.manifest)
	var err error
	f.signature, err = ecdsa.SignASN1(rand.Reader, f.key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
}
func (f signedFixture) verified(t *testing.T) Bundle {
	t.Helper()
	b, err := Verify(f.public, f.manifest, f.signature, f.payload)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBundleRejectsUntrustedOrAmbiguousInputs(t *testing.T) {
	tests := map[string]func(*signedFixture){
		"tampered manifest": func(f *signedFixture) { f.manifest[0] = '[' },
		"tampered payload":  func(f *signedFixture) { f.payload["ctrldb-agent"][0] = 'X' },
		"wrong key":         func(f *signedFixture) { f.public = fixture(t).public },
		"missing signature": func(f *signedFixture) { f.signature = nil },
		"extra payload":     func(f *signedFixture) { f.payload["surprise"] = []byte("extra") },
		"missing payload":   func(f *signedFixture) { delete(f.payload, "ctrldb-agent") },
		"duplicate field": func(f *signedFixture) {
			f.manifest = []byte(strings.Replace(string(f.manifest), `"schema":"HostReleaseV1"`, `"schema":"HostReleaseV1","schema":"HostReleaseV1"`, 1))
			f.sign(t)
		},
		"unknown field": func(f *signedFixture) { f.manifest = append([]byte(`{"extra":true,`), f.manifest[1:]...); f.sign(t) },
		"trailing JSON": func(f *signedFixture) { f.manifest = append(f.manifest, []byte(`{}`)...); f.sign(t) },
		"unsupported platform": func(f *signedFixture) {
			f.manifest = []byte(strings.Replace(string(f.manifest), "linux/amd64", "linux/arm64", 1))
			f.sign(t)
		},
		"path escape": func(f *signedFixture) {
			f.manifest = []byte(strings.Replace(string(f.manifest), "scripts/mdb-inspect.js", "../mdb-inspect.js", 1))
			f.sign(t)
		},
		"writable executable": func(f *signedFixture) {
			f.manifest = []byte(strings.Replace(string(f.manifest), `"mode":488`, `"mode":511`, 1))
			f.sign(t)
		},
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			f := fixture(t)
			modify(&f)
			b, err := Verify(f.public, f.manifest, f.signature, f.payload)
			if err == nil || b.Digest() != "" {
				t.Fatal("untrusted bundle accepted")
			}
		})
	}
}
func TestBundleRejectsSignedCatalogInconsistency(t *testing.T) {
	f := fixture(t)
	f.payload["AGENT-CHECKSUMS.txt"] = []byte("unrelated catalog")
	var document Manifest
	if err := json.Unmarshal(f.manifest, &document); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(f.payload["AGENT-CHECKSUMS.txt"])
	document.Files[0].SHA256 = hex.EncodeToString(sum[:])
	var err error
	f.manifest, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	f.sign(t)
	if _, err := Verify(f.public, f.manifest, f.signature, f.payload); err == nil {
		t.Fatal("inconsistent catalog accepted")
	}
}
func TestVerifiedBundleOwnsItsBytes(t *testing.T) {
	f := fixture(t)
	b := f.verified(t)
	f.payload["ctrldb-agent"][0] = 'X'
	f.manifest[0] = 'X'
	f.signature[0] ^= 1
	f.public[0] = 'X'
	if _, err := Verify(b.publicKey, b.manifest, b.signature, b.files); err != nil {
		t.Fatal("input mutation altered verified bundle", err)
	}
}
