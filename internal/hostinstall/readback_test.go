// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type readbackFixture struct {
	dir, release                                     string
	parent                                           *os.Root
	bundle, key, signature, result, operation, stack string
	trusted                                          []byte
}

// newReadbackFixture installs a real signed bundle with the production
// installer below a private parent and writes the original operation records.
func newReadbackFixture(t *testing.T, stack string) readbackFixture {
	t.Helper()
	f := fixture(t)
	b := f.verified(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, stack), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(dir, stack))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallFirst(context.Background(), root, b); err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	operation := "op-0123456789abcdef"
	intent, _ := json.Marshal(map[string]any{"schema": "BootstrapResultV1", "state": "intent", "operation": operation, "stack": stack, "digest": b.Digest(), "stackCreated": false})
	result, _ := json.Marshal(map[string]any{"schema": "BootstrapResultV1", "state": "installed"})
	for name, data := range map[string][]byte{".ctrldb-" + operation + ".intent.json": intent, ".ctrldb-" + operation + ".result.json": result} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	signature, _ := b.VerificationMetadata()
	return readbackFixture{dir, filepath.Join(dir, stack, ".release-"+b.Digest()), parent, b.Digest(), readbackDigest(f.public), signature, readbackDigest(result), operation, stack, f.public}
}

func (f readbackFixture) read() (InstallationVerification, error) {
	return ReadInstallation(context.Background(), f.parent, f.stack, f.bundle, f.key, f.signature, f.result, f.operation, f.trusted)
}

func TestReadInstallationReportsVerifiedRelease(t *testing.T) {
	for _, stack := range []string{"ctrldb", "ctrldb-staging", "ctrldb-installer-test"} {
		f := newReadbackFixture(t, stack)
		got, err := f.read()
		if err != nil || got.Schema != "HostInstallationVerificationV1" || got.ManifestSHA256 != f.bundle || got.PublicKeySHA256 != f.key || got.SignatureSHA256 != f.signature || got.ResultSHA256 != f.result || got.Files != 4 || !hashPattern.MatchString(got.SnapshotSHA256) {
			t.Fatal("verified installation refused", stack, got, err)
		}
		encoded, _ := json.Marshal(got)
		if string(encoded[:len(`{"Schema":"HostInstallationVerificationV1","ManifestSHA256":`)]) != `{"Schema":"HostInstallationVerificationV1","ManifestSHA256":` {
			t.Fatal("verification wire format changed")
		}
	}
}

func TestReadInstallationRefusesChangedOrUnsafeState(t *testing.T) {
	for _, fault := range []string{"payload", "signature", "public-key", "mode", "symlink", "activation", "receipt", "scripts-mode", "installation-record", "intent", "stack-mode", "stack-path", "key-argument", "trusted-key", "signature-argument", "foreign-operation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			f := newReadbackFixture(t, "ctrldb-test")
			ctx := context.Background()
			write := func(path string, data []byte) {
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "payload":
				write(filepath.Join(f.release, "ctrldb-agent"), []byte("changed"))
			case "signature":
				write(filepath.Join(f.release, "release-manifest.sig"), []byte("changed"))
			case "public-key":
				write(filepath.Join(f.release, "release-key.pem"), []byte("changed"))
			case "mode":
				_ = os.Chmod(filepath.Join(f.release, "ctrldb-agent"), 0777)
			case "symlink":
				_ = os.Remove(filepath.Join(f.release, "ctrldb-agent"))
				_ = os.Symlink("ctrldb-run", filepath.Join(f.release, "ctrldb-agent"))
			case "activation":
				_ = os.Remove(filepath.Join(f.dir, f.stack, "bin"))
				_ = os.Symlink("foreign", filepath.Join(f.dir, f.stack, "bin"))
			case "receipt":
				write(filepath.Join(f.dir, ".ctrldb-"+f.operation+".result.json"), []byte("changed"))
			case "scripts-mode":
				_ = os.Chmod(filepath.Join(f.release, "scripts"), 0755)
			case "installation-record":
				_ = os.Chmod(filepath.Join(f.release, "INSTALLATION.json"), 0600)
				write(filepath.Join(f.release, "INSTALLATION.json"), []byte(`{"Schema":"HostInstallationV1","Digest":"foreign"}`))
				_ = os.Chmod(filepath.Join(f.release, "INSTALLATION.json"), 0640)
			case "intent":
				raw, _ := json.Marshal(map[string]any{"state": "intent", "operation": f.operation, "stack": f.stack, "digest": f.bundle, "stackCreated": true})
				write(filepath.Join(f.dir, ".ctrldb-"+f.operation+".intent.json"), raw)
			case "stack-mode":
				_ = os.Chmod(filepath.Join(f.dir, f.stack), 0755)
			case "stack-path":
				f.stack = "../" + f.stack
			case "key-argument":
				f.key = f.signature
			case "trusted-key":
				f.trusted = append([]byte(nil), f.trusted...)
				f.trusted[len(f.trusted)-2] ^= 1
			case "signature-argument":
				f.signature = f.key
			case "foreign-operation":
				f.operation = "op-ffffffffffffffff"
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := ReadInstallation(ctx, f.parent, f.stack, f.bundle, f.key, f.signature, f.result, f.operation, f.trusted)
			if err == nil || got != (InstallationVerification{}) {
				t.Fatal("changed or unsafe installation reported as verified")
			}
		})
	}
}
