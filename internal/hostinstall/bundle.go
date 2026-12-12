// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostinstall verifies release payloads before first-install activation.
package hostinstall

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"sort"
)

const maxBundleBytes = 128 << 20

// Manifest is signed as its exact canonical encoding/json representation.
// The trusted key is an enrollment input, never a key supplied by the bundle.
type Manifest struct {
	Schema   string `json:"schema"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Files    []File `json:"files"`
}
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}
type Bundle struct {
	digest, version                string
	manifest, signature, publicKey []byte
	files                          map[string][]byte
	modes                          map[string]uint32
}

func (b Bundle) Digest() string  { return b.digest }
func (b Bundle) Version() string { return b.version }

// VerificationMetadata identifies independently verified files for the remote
// installation readback. It carries no installation or dispatch authority.
func (b Bundle) VerificationMetadata() (signatureSHA256 string, files int) {
	if b.digest == "" {
		return "", 0
	}
	sum := sha256.Sum256(b.signature)
	return hex.EncodeToString(sum[:]), len(b.files)
}

var versionPattern = regexp.MustCompile(`^0\.[1-9][0-9]?\.([1-9]|10)(-dev)?$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var scriptPattern = regexp.MustCompile(`^scripts/(mdb|host)-[a-z0-9-]{1,60}\.js$`)

// Verify rejects inconsistent, oversized, noncanonical, or unsigned payloads.
// Payload copies ensure changes to caller-owned buffers cannot alter installation.
// First enrollment still requires explicit acceptance of the release/key origin;
// a self-consistent attacker-chosen key is not an independent trust anchor.
func Verify(trustedKeyPEM, manifest, signature []byte, payload map[string][]byte) (Bundle, error) {
	if len(trustedKeyPEM) > 4096 || len(manifest) > 65536 || len(manifest) == 0 || len(signature) > 256 || len(payload) < 3 || len(payload) > 64 {
		return Bundle{}, errors.New("invalid host bundle bounds")
	}
	block, rest := pem.Decode(trustedKeyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return Bundle{}, errors.New("invalid host release key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Bundle{}, errors.New("invalid host release key")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return Bundle{}, errors.New("unsupported host release key")
	}
	digest := sha256.Sum256(manifest)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return Bundle{}, errors.New("host release signature rejected")
	}
	var document Manifest
	decoder := json.NewDecoder(bytes.NewReader(manifest))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Bundle{}, errors.New("invalid host release manifest")
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, manifest) {
		return Bundle{}, errors.New("noncanonical host release manifest")
	}
	if document.Schema != "HostReleaseV1" || !versionPattern.MatchString(document.Version) || document.Platform != "linux/amd64" || len(document.Files) != len(payload) {
		return Bundle{}, errors.New("unsupported host release manifest")
	}
	bundle := Bundle{version: document.Version, digest: hex.EncodeToString(digest[:]), manifest: append([]byte(nil), manifest...), signature: append([]byte(nil), signature...), publicKey: append([]byte(nil), trustedKeyPEM...), files: make(map[string][]byte), modes: make(map[string]uint32)}
	previous := ""
	total := 0
	for _, file := range document.Files {
		if file.Name <= previous || !permittedFile(file) || !hashPattern.MatchString(file.SHA256) {
			return Bundle{}, errors.New("invalid host release entry")
		}
		previous = file.Name
		data, exists := payload[file.Name]
		if !exists || len(data) == 0 || len(data) > maxBundleBytes-total {
			return Bundle{}, errors.New("invalid host release payload")
		}
		total += len(data)
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != file.SHA256 {
			return Bundle{}, errors.New("host release payload checksum rejected")
		}
		bundle.files[file.Name] = append([]byte(nil), data...)
		bundle.modes[file.Name] = file.Mode
	}
	for _, name := range []string{"ctrldb-agent", "ctrldb-run", "AGENT-CHECKSUMS.txt"} {
		if _, ok := bundle.files[name]; !ok {
			return Bundle{}, errors.New("incomplete host release")
		}
	}
	// The catalog has exactly the installed executable/script bytes, not a second
	// independently mutable list of hashes accepted by a runner.
	var checksums bytes.Buffer
	for _, file := range document.Files {
		if file.Name != "AGENT-CHECKSUMS.txt" {
			_, _ = fmt.Fprintf(&checksums, "%s  %s\n", file.SHA256, file.Name)
		}
	}
	if !bytes.Equal(checksums.Bytes(), bundle.files["AGENT-CHECKSUMS.txt"]) {
		return Bundle{}, errors.New("host release catalog mismatch")
	}
	return bundle, nil
}
func permittedFile(file File) bool {
	switch file.Name {
	case "ctrldb-agent", "ctrldb-run":
		return file.Mode == 0750
	case "AGENT-CHECKSUMS.txt":
		return file.Mode == 0640
	default:
		return file.Mode == 0640 && scriptPattern.MatchString(file.Name)
	}
}
func (b Bundle) names() []string {
	names := make([]string, 0, len(b.files))
	for name := range b.files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// PayloadSHA256 exposes identity only, for matching a compiled command catalog
// against the independently verified installed release before dispatch.
func (b Bundle) PayloadSHA256(name string) (string, error) {
	data, ok := b.files[name]
	if !ok {
		return "", errors.New("payload absent from verified host release")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
