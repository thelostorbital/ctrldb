// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

// This opt-in native acceptance test installs only compiled-catalog files at
// their real host paths. Run exclusively on a separately ledgered disposable
// host. It never executes vendor binaries or proves controller/host-claim wiring.
func TestNativeRuntimeInstallation(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_RUNTIME_INSTALL") != "1" {
		t.Skip("requires explicitly owned disposable native host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires root Linux amd64")
	}
	const journal = "/var/lib/ctrldb-native-runtime-install"
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal("refuse existing native installation journal", err)
	}
	root, err := os.OpenRoot(journal)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	a := &nativeInstallAuthority{root: root}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	installed, err := Install(ctx, os.Getenv("CTRLDB_RUNTIME_PACKAGE_ROOT"), a)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	if installed.SHA256() != CatalogSHA256() || installed.Revalidate(ctx) != nil || a.count != len(a.targets) {
		t.Fatal("incomplete native installation proof")
	}
	if err := a.write("result.json", struct {
		Schema, CatalogSHA256 string
		Files                 int
		Executed              bool
	}{"NativeRuntimeInstallationV1", installed.SHA256(), a.count, false}); err != nil {
		t.Fatal(err)
	}
	retry := &nativeInstallAuthority{root: root}
	if replacement, err := Install(ctx, os.Getenv("CTRLDB_RUNTIME_PACKAGE_ROOT"), retry); err == nil || replacement != nil || retry.consumed {
		t.Fatal("native installation adopted or replaced existing files")
	}
}

type nativeInstallAuthority struct {
	root     *os.Root
	targets  []InstallTarget
	consumed bool
	count    int
}

func (a *nativeInstallAuthority) BeforeInstall(ctx context.Context, digest string, targets []InstallTarget) error {
	if a.consumed || ctx.Err() != nil || digest != CatalogSHA256() || !ValidInstallTargets(targets) {
		return errors.New("invalid native install intent")
	}
	a.consumed = true
	if err := a.write("intent.json", struct {
		CatalogSHA256 string
		Targets       []InstallTarget
	}{digest, targets}); err != nil {
		return err
	}
	a.targets = append([]InstallTarget(nil), targets...)
	return nil
}
func (a *nativeInstallAuthority) Revalidate(ctx context.Context) error {
	if ctx.Err() != nil || !a.consumed || len(a.targets) == 0 || !hostfs.RootOwnedByCurrentUser(a.root) {
		return errors.New("native install authority unavailable")
	}
	return nil
}
func (a *nativeInstallAuthority) RecordInstalled(ctx context.Context, r InstallReceipt) error {
	if ctx.Err() != nil || a.count >= len(a.targets) || r.Schema != "HostRuntimeInstalledV1" || r.CatalogSHA256 != CatalogSHA256() || r.Target != a.targets[a.count] {
		return errors.New("unexpected native install result")
	}
	if err := a.write("receipt-"+strconv.Itoa(a.count)+".json", r); err != nil {
		return err
	}
	a.count++
	return nil
}
func (a *nativeInstallAuthority) write(name string, record any) error {
	file, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := json.NewEncoder(file).Encode(record); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	dir, err := a.root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
