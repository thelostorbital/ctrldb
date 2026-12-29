// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func executorCLIHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func executorCLIArtifacts(t *testing.T) (hostExecutorFlags, []byte, []byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../hostinstall/testdata/packager-host.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Manifest []byte            `json:"manifest"`
		Payload  map[string][]byte `json:"payload"`
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("fixture")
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
	digest := sha256.Sum256(fixture.Manifest)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var manifest hostinstall.Manifest
	if json.Unmarshal(fixture.Manifest, &manifest) != nil {
		t.Fatal("manifest")
	}
	modes := map[string]int64{"release-manifest.json": 0640, "release-manifest.sig": 0640}
	for _, file := range manifest.Files {
		modes[file.Name] = int64(file.Mode)
	}
	fixture.Payload["release-manifest.json"] = fixture.Manifest
	fixture.Payload["release-manifest.sig"] = signature
	names := make([]string, 0, len(fixture.Payload))
	for name := range fixture.Payload {
		names = append(names, name)
	}
	sort.Strings(names)
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, name := range names {
		data := fixture.Payload[name]
		if writer.WriteHeader(&tar.Header{Name: name, Mode: modes[name], Size: int64(len(data)), Format: tar.FormatUSTAR, Typeflag: tar.TypeReg}) != nil {
			t.Fatal("header")
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if writer.Close() != nil {
		t.Fatal("archive close")
	}
	executable := make([]byte, 64)
	copy(executable, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	root := t.TempDir()
	f := hostExecutorFlags{filepath.Join(root, "bootstrap"), executorCLIHash(executable), filepath.Join(root, "release.tar"), filepath.Join(root, "key.pem"), executorCLIHash(trusted)}
	for name, data := range map[string][]byte{f.bootstrap: executable, f.archive: buffer.Bytes(), f.key: trusted} {
		if os.WriteFile(name, data, 0600) != nil {
			t.Fatal("artifact write")
		}
	}
	return f, executable, buffer.Bytes(), trusted
}
func executorCLIArguments(f hostExecutorFlags) []string {
	return []string{"--host-bootstrap", f.bootstrap, "--host-bootstrap-sha256", f.bootstrapPin, "--host-release", f.archive, "--host-release-key", f.key, "--host-release-key-sha256", f.keyPin}
}
func TestProvisioningPlanBindsVerifiedHostExecutor(t *testing.T) {
	f, executable, archive, key := executorCLIArtifacts(t)
	expected, err := provision.ReviewHostExecutor(context.Background(), executable, archive, key, f.bootstrapPin, f.keyPin)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "plan.json")
	args := append([]string{"provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", output}, executorCLIArguments(f)...)
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, args...)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := provision.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := plan.HostExecutor(fixedNow)
	if err != nil || actual != expected {
		t.Fatal("executor review mismatch", err)
	}
	if bytes.Contains(raw, []byte(f.archive)) || bytes.Contains(raw, key) {
		t.Fatal("artifact content or path leaked")
	}
	if _, err := plan.HostExecutor(fixedNow.Add(24 * time.Hour)); err == nil {
		t.Fatal("expired executor review accepted")
	}
}
func TestHostExecutorInputsFailBeforeProviderAccess(t *testing.T) {
	for _, fault := range []string{"missing-flags", "wrong-key-pin", "changed-installer", "changed-archive", "directory"} {
		t.Run(fault, func(t *testing.T) {
			f, _, archive, _ := executorCLIArtifacts(t)
			switch fault {
			case "missing-flags":
				f.keyPin = ""
			case "wrong-key-pin":
				f.keyPin = f.bootstrapPin
			case "changed-installer":
				if os.WriteFile(f.bootstrap, []byte("changed"), 0600) != nil {
					t.Fatal("write")
				}
			case "changed-archive":
				archive[len(archive)/2] ^= 1
				if os.WriteFile(f.archive, archive, 0600) != nil {
					t.Fatal("write")
				}
			case "directory":
				f.archive = t.TempDir()
			}
			called := false
			reader := provisioningObserverFunc(func(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
				called = true
				return observation.ProvisioningInventory{}, nil
			})
			output := filepath.Join(t.TempDir(), "plan.json")
			args := append([]string{"provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", output}, executorCLIArguments(f)...)
			result := runCLI(t, Providers{Provisioning: reader}, fixedNow, args...)
			if result.code != ExitPreconditionFailed || called {
				t.Fatal("invalid artifact reached provider", result)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("invalid artifacts produced plan")
			}
		})
	}
}

func TestHostExecutorReviewRejectsCanceledInput(t *testing.T) {
	f, executable, archive, key := executorCLIArtifacts(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provision.ReviewHostExecutor(ctx, executable, archive, key, f.bootstrapPin, f.keyPin); err == nil {
		t.Fatal("canceled payload review accepted")
	}
}
