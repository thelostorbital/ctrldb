// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"slices"
	"sort"
	"testing"
	"time"
)

// No owner, credentials, process boundary or artifact is supplied. Missing
// original creation custody must be rejected before any of them can be used.
func TestHostInstallationRequiresOriginalCompletedCustody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, item := range []struct {
		name  string
		value *approvedDeploymentPrerequisites
		ctx   context.Context
	}{
		{"nil", nil, context.Background()},
		{"empty", &approvedDeploymentPrerequisites{}, context.Background()},
		{"missing-original-handles", &approvedDeploymentPrerequisites{provider: &approvedPrivateNetwork{phase: "host-read-binding-verified"}}, context.Background()},
		{"canceled", &approvedDeploymentPrerequisites{provider: &approvedPrivateNetwork{phase: "host-read-binding-verified"}}, ctx},
	} {
		t.Run(item.name, func(t *testing.T) {
			response, err := item.value.installHost(item.ctx, nil, nil, nil)
			if err == nil || len(response) != 0 {
				t.Fatal("installation admitted without original live custody")
			}
		})
	}
}

type deploymentHostFixture struct {
	Executable, Archive, Key []byte
	LoginCA                  []byte
	Review                   provision.HostExecutorReview
}

func TestApprovedHostInstallerThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	artifacts := deploymentHostArtifacts(t)
	runApprovedStorageFactory(t, artifacts, []string{"network-instance-access-install-denied"})
}
func deploymentHostArtifacts(t *testing.T) *deploymentHostFixture {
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
	review, err := provision.ReviewHostExecutor(context.Background(), executable, buffer.Bytes(), trusted, backupHash(executable), backupHash(trusted))
	if err != nil {
		t.Fatal(err)
	}
	_, ca, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &deploymentHostFixture{LoginCA: ca, Executable: executable, Archive: buffer.Bytes(), Key: trusted, Review: review}
}

func verifyHostInstallerFactory(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string) {
	t.Helper()
	f := state.Installation
	if state.Fault != "network-instance-access-install-denied" {
		verifySuccessfulHostInstaller(t, result, state, path)
		return
	}
	raw, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key)
	if err == nil || len(result.HostInstallation) != 0 || len(raw) == 0 {
		t.Fatal("denied installer outcome", err)
	}
	saved, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(saved, state) != nil || !slices.Contains(state.Events, "installer-login-denied") {
		t.Fatal("installer did not reach scoped login permission check", err)
	}
	s := result.provider.hostInstaller
	if s == nil || s.journal == nil || len(s.journal.records["intent"].data) == 0 || len(s.journal.records["sign-intent"].data) != 0 || len(s.journal.records["dispatch"].data) != 0 {
		t.Fatal("denial did not stop before certificate and installation")
	}
	if _, again := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); again == nil {
		t.Fatal("failed installer replay admitted")
	}
}

func (s storageFactorySDKState) now() time.Time {
	if s.RealClock {
		return time.Now().UTC()
	}
	// Measure wall time in both processes: the fake provider reads WallStart
	// back from the state file without a monotonic reading, so a monotonic
	// in-process clock drifts from it whenever the host corrects its wall clock
	// (GitHub macOS run 48080319584: lock creation time outside the write window).
	return s.ClockStart.Add(time.Now().Round(0).Sub(s.WallStart.Round(0)) / s.clockDivisor()).UTC()
}

// clockDivisor is how much slower than wall time the fixture provider clock
// runs: ten times by default.
func (s storageFactorySDKState) clockDivisor() time.Duration {
	if s.ClockDivisor > 0 {
		return time.Duration(s.ClockDivisor)
	}
	return 10
}

func TestApprovedHostInstallerSuccessThroughSDK(t *testing.T) {
	artifacts := deploymentHostArtifacts(t)
	// The connected fixture expires the initial quote after admission and
	// before installation, which must then reobserve prices.
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, artifacts, []string{"network-instance-access-install"})
}

func TestApprovedHostInstallerUncertainCertificateThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-certificate-uncertain"})
}

func TestApprovedHostInstallerNeedsAConnectionFirstThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	saved := hostConnectionWait
	hostConnectionWait = 200 * time.Millisecond
	t.Cleanup(func() { hostConnectionWait = saved })
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-unreachable"})
}

func TestApprovedHostInstallerControlReadDeniedThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-control-read-denied"})
}

func TestApprovedHostInstallerUncertainReadbackCertificateThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-readback-certificate-uncertain"})
}

func TestApprovedHostInstallerRecordsSafeSSHFailureThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-ssh-rejected"})
}

func TestApprovedHostInstallerRecordsSafeReadbackFailureThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-readback-invalid"})
}
