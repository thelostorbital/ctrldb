// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// Generates only local, explicitly requested native-test enrollment artifacts.
// The two inert executable payloads are intentional NON-EXECUTABLE TEST FIXTURE
// bytes, not implementations of ctrldb-agent/ctrldb-run. The native host test
// invokes public Go APIs directly and must not claim CLI/agent acceptance.
// The ephemeral test signing private key is never written or printed.
func TestPrepareNativeEngineArtifacts(t *testing.T) {
	destination := os.Getenv("CTRLDB_NATIVE_ENGINE_ARTIFACTS")
	if destination == "" {
		t.Skip("explicit new native-test artifact directory required")
	}
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	payload := map[string][]byte{
		"ctrldb-agent": []byte("INERT NATIVE HOST API TEST FIXTURE; NOT A RELEASE AGENT\n"),
		"ctrldb-run":   []byte("INERT NATIVE HOST API TEST FIXTURE; NOT A RELEASE RUNNER\n"),
	}
	for _, id := range []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"} {
		script, err := hostcatalog.Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		payload["scripts/"+id+".js"] = script.Bytes()
	}
	names := make([]string, 0, len(payload))
	for name := range payload {
		names = append(names, name)
	}
	sort.Strings(names)
	var checksums bytes.Buffer
	for _, name := range names {
		_, _ = fmt.Fprintf(&checksums, "%s  %s\n", nativeHash(payload[name]), name)
	}
	payload["AGENT-CHECKSUMS.txt"] = checksums.Bytes()
	names = append(names, "AGENT-CHECKSUMS.txt")
	sort.Strings(names)
	manifest := hostinstall.Manifest{Schema: "HostReleaseV1", Version: "0.1.1-dev", Platform: "linux/amd64"}
	for _, name := range names {
		mode := uint32(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		manifest.Files = append(manifest.Files, hostinstall.File{Name: name, SHA256: nativeHash(payload[name]), Mode: mode})
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := hostinstall.Verify(public, encoded, signature, payload)
	if err != nil {
		t.Fatal(err)
	}
	archiveFiles := map[string][]byte{}
	modes := map[string]int64{}
	for _, entry := range manifest.Files {
		archiveFiles[entry.Name] = payload[entry.Name]
		modes[entry.Name] = int64(entry.Mode)
	}
	archiveFiles["release-manifest.json"] = encoded
	archiveFiles["release-manifest.sig"] = signature
	modes["release-manifest.json"], modes["release-manifest.sig"] = 0640, 0640
	names = nil
	for name := range archiveFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, name := range names {
		data := archiveFiles[name]
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: modes[name], Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	verified, err := hostinstall.ReadArchive(context.Background(), public, bytes.NewReader(archive.Bytes()))
	if err != nil || verified.Digest() != bundle.Digest() {
		t.Fatal("native fixture archive not verified", err)
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal("artifact destination must be new", err)
	}
	root, err := os.OpenRoot(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for name, data := range map[string][]byte{"test-release-key.pem": public, "test-release.tar": archive.Bytes()} {
		file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(data)
		syncErr := file.Sync()
		closeErr := file.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("artifact durability unknown")
		}
	}
	result := struct {
		Schema          string `json:"schema"`
		TestFixtureOnly bool   `json:"testFixtureOnly"`
		Stack           string `json:"stack"`
		DataMount       string `json:"dataMount"`
		EngineSHA256    string `json:"engineSHA256"`
		RuntimeSHA256   string `json:"runtimeSHA256"`
		BundleSHA256    string `json:"bundleSHA256"`
		ArchiveSHA256   string `json:"archiveSHA256"`
		PublicKeySHA256 string `json:"publicKeySHA256"`
	}{"NativeEngineTestArtifactsV1", true, layout.StackDirectory(), layout.DataMount(), engine.SHA256(), hostruntime.CatalogSHA256(), bundle.Digest(), nativeHash(archive.Bytes()), nativeHash(public)}
	if err := writeStageRecord(root, "artifacts.json", result); err != nil {
		t.Fatal(err)
	}
	t.Log("native API test artifacts written to", filepath.Clean(destination), "; not release binaries")
}
