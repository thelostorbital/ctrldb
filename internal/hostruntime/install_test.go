// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type installTestAuthority struct {
	started  bool
	targets  []InstallTarget
	receipts []InstallReceipt
	before   func() error
	check    func() error
	record   func() error
}

func (a *installTestAuthority) BeforeInstall(_ context.Context, _ string, targets []InstallTarget) error {
	if a.started {
		return errors.New("replayed")
	}
	a.started = true
	a.targets = append([]InstallTarget(nil), targets...)
	if a.before != nil {
		return a.before()
	}
	return nil
}
func (a *installTestAuthority) Revalidate(ctx context.Context) error {
	if !a.started || ctx.Err() != nil {
		return errors.New("unauthorized")
	}
	if a.check != nil {
		return a.check()
	}
	return nil
}
func (a *installTestAuthority) RecordInstalled(_ context.Context, r InstallReceipt) error {
	if a.record != nil {
		if err := a.record(); err != nil {
			return err
		}
	}
	a.receipts = append(a.receipts, r)
	return nil
}
func runtimeDestination(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
func installFixtureRuntime(ctx context.Context, source, target *os.Root, files []executable, a InstallAuthority) (*Installation, error) {
	return install(ctx, source, target, files, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()), a)
}
func TestRuntimeInstallCreatesOnlyPinnedFiles(t *testing.T) {
	source, files := runtimeFixture(t)
	target := runtimeDestination(t)
	a := &installTestAuthority{}
	installed, err := installFixtureRuntime(context.Background(), source, target, files, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.Revalidate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(a.targets) != 4 || len(a.receipts) != 4 {
		t.Fatal("missing directory or file receipts")
	}
	for i, r := range a.receipts {
		if r.Target != a.targets[i] || r.Schema != "HostRuntimeInstalledV1" || r.CatalogSHA256 != strings.Repeat("a", 64) {
			t.Fatal("receipt not bound to intent")
		}
	}
	second := &installTestAuthority{}
	if _, err := installFixtureRuntime(context.Background(), source, target, files, second); err == nil || second.started {
		t.Fatal("adopted existing runtime")
	}
	name := target.Name()
	installed.Close()
	if _, err := os.Stat(filepath.Join(name, "usr/bin/containerd")); err != nil {
		t.Fatal("close deleted installed files")
	}
}
func TestRuntimeInstallRefusesBeforeIntent(t *testing.T) {
	for _, fault := range []string{"source hash", "target exists", "target symlink", "writable parent", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			source, files := runtimeFixture(t)
			target := runtimeDestination(t)
			a := &installTestAuthority{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := target.Mkdir("usr", 0755); err != nil {
				t.Fatal(err)
			}
			if err := target.Mkdir("usr/bin", 0755); err != nil {
				t.Fatal(err)
			}
			var err error
			switch fault {
			case "source hash":
				files[0].SHA256 = strings.Repeat("0", 64)
			case "target exists":
				err = target.WriteFile("usr/bin/containerd", []byte("existing"), 0600)
			case "target symlink":
				err = target.Symlink("missing", "usr/bin/containerd")
			case "writable parent":
				err = target.Chmod("usr/bin", 0777)
			case "canceled":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := installFixtureRuntime(ctx, source, target, files, a); err == nil || a.started {
				t.Fatal("unsafe preflight reached intent")
			}
			if _, err := target.Stat("usr/bin/dockerd"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote unrelated file")
			}
		})
	}
}
func TestRuntimeInstallInterruptionsPreservePartialFiles(t *testing.T) {
	for _, fault := range []string{"authority", "source drift", "collision", "parent drift", "cancel before executable", "receipt failure"} {
		t.Run(fault, func(t *testing.T) {
			source, files := runtimeFixture(t)
			target := runtimeDestination(t)
			a := &installTestAuthority{}
			if err := target.Mkdir("usr", 0755); err != nil {
				t.Fatal(err)
			}
			if err := target.Mkdir("usr/bin", 0755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.before = func() error {
				switch fault {
				case "authority":
					return errors.New("refused")
				case "source drift":
					return source.WriteFile("usr/bin/containerd", []byte("tampered"), 0755)
				case "collision":
					return target.WriteFile("usr/bin/containerd", []byte("existing"), 0600)
				case "parent drift":
					return target.Chmod("usr/bin", 0777)
				}
				return nil
			}
			if fault == "cancel before executable" {
				a.check = func() error {
					if _, err := target.Stat("usr/bin/containerd"); err == nil {
						cancel()
					}
					return nil
				}
			}
			if fault == "receipt failure" {
				a.record = func() error { return errors.New("record failed") }
			}
			if _, err := installFixtureRuntime(ctx, source, target, files, a); err == nil {
				t.Fatal("partial failure accepted")
			}
			if _, err := target.Stat("usr/bin/dockerd"); !os.IsNotExist(err) {
				t.Fatal("continued after failure")
			}
			if fault == "collision" {
				data, err := target.ReadFile("usr/bin/containerd")
				if err != nil || string(data) != "existing" {
					t.Fatal("replaced collision")
				}
			}
			if fault == "cancel before executable" {
				info, err := target.Stat("usr/bin/containerd")
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatal("unverified partial became executable or disappeared")
				}
			}
			if fault == "receipt failure" {
				info, err := target.Stat("usr/bin/containerd")
				if err != nil || info.Mode().Perm() != 0755 {
					t.Fatal("lost already installed file")
				}
			}
			if _, err := installFixtureRuntime(context.Background(), source, target, files, a); err == nil {
				t.Fatal("reused consumed authority")
			}
		})
	}
}

func TestRuntimeInstallRejectsUnsupportedProductionHost(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported host; installation requires isolated native setup")
	}
	a := &installTestAuthority{}
	if proof, err := Install(context.Background(), t.TempDir(), a); err == nil || proof != nil || a.started {
		t.Fatal("unsupported runtime reached writes")
	}
}

// Opt-in actual vendor-byte copy into a fresh local temporary tree. This is not
// proof of root Linux installation, activation, compatibility or security.
func TestVendorRuntimeInstallation(t *testing.T) {
	directory := os.Getenv("CTRLDB_RUNTIME_PACKAGE_ROOT")
	if directory == "" {
		t.Skip("no verified vendor tree supplied")
	}
	source, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	var catalog catalog
	if err := json.Unmarshal(CatalogJSON(), &catalog); err != nil {
		t.Fatal(err)
	}
	target := runtimeDestination(t)
	a := &installTestAuthority{}
	proof, err := install(context.Background(), source, target, catalog.Executables, CatalogSHA256(), uint32(os.Geteuid()), uint32(os.Getegid()), a)
	if err != nil {
		t.Fatal(err)
	}
	defer proof.Close()
	if proof.SHA256() != CatalogSHA256() || proof.Revalidate(context.Background()) != nil || !ValidInstallTargets(a.targets) || len(a.receipts) != len(a.targets) {
		t.Fatal("vendor installation proof incomplete")
	}
	t.Log("copied and verified all compiled vendor executables in a fresh local tree; no binaries executed")
}
