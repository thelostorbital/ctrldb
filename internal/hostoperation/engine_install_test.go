// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

type installFixture struct {
	staged            *StagedEngine
	claim             *Claim
	now               time.Time
	units, run, state string
}

func newInstallFixture(t *testing.T) installFixture {
	t.Helper()
	c, files, now := engineFixture(t)
	staged, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(staged.Close)
	base := t.TempDir()
	f := installFixture{staged: staged, claim: c, now: now, units: filepath.Join(base, "units"), run: filepath.Join(base, "run"), state: filepath.Join(base, "state")}
	for _, dir := range []string{f.units, f.run, f.state} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return f
}
func (f installFixture) install(ctx context.Context, check func(context.Context) error) (*InstalledEngine, error) {
	return f.staged.installFiles(ctx, f.now, f.claim.root.Name(), f.units, f.run, f.state, check)
}
func emptyNamespace(context.Context) error { return nil }

func TestDaemonChildPermissionsPreservePrivateOuterState(t *testing.T) {
	f := newInstallFixture(t)
	installed, err := f.install(context.Background(), emptyNamespace)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	files := f.staged.files
	if filepath.Dir(files.DockerRootDirectory()) != files.StateDirectory() {
		t.Fatal("Docker data is not inside the private outer directory")
	}
	outer := filepath.Join(f.state, filepath.Base(files.StateDirectory()))
	child := filepath.Join(outer, filepath.Base(files.DockerRootDirectory()))
	// Reproduce dockerd's real data-root mode without executing a daemon.
	if err := os.Mkdir(child, 0710); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0710); err != nil {
		t.Fatal(err)
	}
	f.claim.mu.Lock()
	defer f.claim.mu.Unlock()
	if installed.state.verifyDirectoriesLocked(context.Background(), f.now, false) != nil {
		t.Fatal("private outer directory rejected valid daemon child state")
	}
	if installed.state.verifyDirectoriesLocked(context.Background(), f.now, true) == nil {
		t.Fatal("pre-start validation adopted existing daemon state")
	}
	if err := os.Chmod(outer, 0710); err != nil {
		t.Fatal(err)
	}
	if installed.state.verifyDirectoriesLocked(context.Background(), f.now, false) == nil {
		t.Fatal("relaxed outer directory permissions accepted")
	}
}

func TestEngineInstallCreatesPrivateFilesAndPreservesOnClose(t *testing.T) {
	f := newInstallFixture(t)
	calls := 0
	installed, err := f.install(context.Background(), func(context.Context) error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	if calls != 2 {
		t.Fatal("namespace not checked again immediately before unit writes")
	}
	if installed.Verify(context.Background(), f.now) != nil {
		t.Fatal("installed files unverified")
	}
	for _, unit := range []string{f.staged.files.ContainerdUnitName(), f.staged.files.UnitName()} {
		info, err := os.Lstat(filepath.Join(f.units, unit))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 {
			t.Fatal("unprotected unit file")
		}
	}
	var receipt struct {
		Schema    string
		Activated bool
	}
	data, err := f.claim.root.ReadFile("engine.install.result.json")
	if err != nil || json.Unmarshal(data, &receipt) != nil || receipt.Schema != "HostEngineInstallReceiptV1" || receipt.Activated {
		t.Fatal("incorrect installation receipt")
	}
	if _, err := f.install(context.Background(), emptyNamespace); err == nil {
		t.Fatal("installation replay admitted")
	}
	copy := *installed
	copy.Close()
	if installed.Verify(context.Background(), f.now) == nil {
		t.Fatal("copied handle bypassed close")
	}
	if _, err := os.Stat(filepath.Join(f.units, f.staged.files.UnitName())); err != nil {
		t.Fatal("close deleted evidence")
	}
}
func TestEngineInstallRefusesBeforeWritingIntent(t *testing.T) {
	for _, mode := range []string{"namespace", "unit", "directory", "symlink", "writable", "expired", "canceled", "staged drift", "wrong stack", "orphan result", "orphan receipt"} {
		t.Run(mode, func(t *testing.T) {
			f := newInstallFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := emptyNamespace
			var err error
			switch mode {
			case "namespace":
				check = func(context.Context) error { return errors.New("synthetic permission refusal") }
			case "unit":
				err = os.WriteFile(filepath.Join(f.units, f.staged.files.UnitName()), []byte("existing"), 0600)
			case "directory":
				err = os.Mkdir(filepath.Join(f.run, filepath.Base(f.staged.files.RuntimeDirectory())), 0700)
			case "symlink":
				original := f.units
				f.units += "-link"
				err = os.Symlink(original, f.units)
			case "writable":
				err = os.Chmod(f.units, 0777)
			case "expired":
				f.now = f.now.Add(time.Hour)
			case "canceled":
				cancel()
			case "staged drift":
				err = f.claim.root.Chmod("engine/daemon.json", 0600)
			case "orphan result":
				err = f.claim.root.WriteFile("engine.install.result.json", []byte("existing"), 0600)
			case "orphan receipt":
				err = f.claim.root.WriteFile("engine.install."+f.staged.files.ContainerdUnitName()+".units.json", []byte("existing"), 0600)
			case "wrong stack":
				_, err = f.staged.installFiles(ctx, f.now, t.TempDir(), f.units, f.run, f.state, check)
				if err == nil {
					t.Fatal("wrong stack adopted")
				}
				err = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode != "wrong stack" {
				if _, err = f.install(ctx, check); err == nil {
					t.Fatal("unsafe installation admitted")
				}
			}
			if _, err = f.claim.root.Stat("engine.install.intent.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote intent")
			}
			if _, err = os.Stat(filepath.Join(f.units, f.staged.files.ContainerdUnitName())); !os.IsNotExist(err) {
				t.Fatal("refusal wrote unit")
			}
		})
	}
}
func TestEngineInstallInterruptionPreservesPartialFilesAndFencesRetry(t *testing.T) {
	for _, mode := range []string{"namespace drift", "cancellation", "unit collision", "parent replacement", "receipt collision"} {
		t.Run(mode, func(t *testing.T) {
			f := newInstallFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			check := func(context.Context) error {
				calls++
				if calls != 2 {
					return nil
				}
				// The second discovery happens after both private directories are durable.
				if _, err := f.claim.root.Stat("engine.install.intent.json"); err != nil {
					t.Fatal("effects preceded intent")
				}
				switch mode {
				case "namespace drift":
					return errors.New("synthetic loaded unit")
				case "cancellation":
					cancel()
				case "unit collision":
					if err := os.WriteFile(filepath.Join(f.units, f.staged.files.ContainerdUnitName()), []byte("existing"), 0600); err != nil {
						t.Fatal(err)
					}
				case "parent replacement":
					if err := os.Rename(f.units, f.units+"-old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(f.units, 0700); err != nil {
						t.Fatal(err)
					}
				case "receipt collision":
					name := "engine.install." + f.staged.files.ContainerdUnitName() + ".units.json"
					if err := f.claim.root.WriteFile(name, []byte("existing"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			if _, err := f.install(ctx, check); err == nil {
				t.Fatal("partial failure accepted")
			}
			if _, err := f.claim.root.Stat("engine.install.result.json"); !os.IsNotExist(err) {
				t.Fatal("invented success")
			}
			for _, dir := range []string{f.run, f.state} {
				if _, err := os.Stat(filepath.Join(dir, filepath.Base(f.staged.files.RuntimeDirectory()))); err != nil {
					t.Fatal("partial evidence removed")
				}
			}
			if _, err := f.install(context.Background(), emptyNamespace); err == nil {
				t.Fatal("retried ambiguous installation")
			}
			if mode == "unit collision" {
				data, err := os.ReadFile(filepath.Join(f.units, f.staged.files.ContainerdUnitName()))
				if err != nil || string(data) != "existing" {
					t.Fatal("overwrote existing unit")
				}
			}
			if _, err := os.Stat(filepath.Join(f.units, f.staged.files.UnitName())); !os.IsNotExist(err) {
				t.Fatal("continued past failure")
			}
		})
	}
}
func TestEngineInstalledFilesRejectDrift(t *testing.T) {
	for _, mode := range []string{"unit bytes", "unit replacement", "permissions", "directory contents", "directory replacement", "parent replacement", "stack replacement", "staged closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newInstallFixture(t)
			installed, err := f.install(context.Background(), emptyNamespace)
			if err != nil {
				t.Fatal(err)
			}
			defer installed.Close()
			unit := filepath.Join(f.units, f.staged.files.UnitName())
			dir := filepath.Join(f.run, filepath.Base(f.staged.files.RuntimeDirectory()))
			switch mode {
			case "unit bytes":
				err = os.Chmod(unit, 0600)
				if err == nil {
					err = os.WriteFile(unit, []byte("tampered"), 0400)
				}
				if err == nil {
					err = os.Chmod(unit, 0400)
				}
			case "unit replacement":
				err = os.Remove(unit)
				if err == nil {
					err = os.WriteFile(unit, f.staged.files.ServiceUnit(), 0400)
				}
			case "permissions":
				err = os.Chmod(unit, 0644)
			case "directory contents":
				err = os.WriteFile(filepath.Join(dir, "unexpected"), []byte("x"), 0600)
			case "directory replacement":
				err = os.Rename(dir, dir+"-old")
				if err == nil {
					err = os.Mkdir(dir, 0700)
				}
			case "parent replacement":
				err = os.Rename(f.units, f.units+"-old")
				if err == nil {
					err = os.Mkdir(f.units, 0700)
				}
			case "stack replacement":
				err = os.Rename(f.claim.root.Name(), f.claim.root.Name()+"-moved")
				if err == nil {
					t.Cleanup(func() { _ = os.RemoveAll(f.claim.root.Name() + "-moved") })
					err = os.Mkdir(f.claim.root.Name(), 0700)
				}
			case "staged closed":
				f.staged.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if installed.Verify(context.Background(), f.now) == nil {
				t.Fatal("installation drift accepted")
			}
		})
	}
}
func TestEngineInstallProductionRejectsUnverifiedNamespace(t *testing.T) {
	f := newInstallFixture(t)
	if _, err := f.staged.InstallFiles(context.Background(), hostsystemd.Namespace{}, f.now); err == nil {
		t.Fatal("unverified namespace accepted")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		if _, err := f.claim.root.Stat("engine.install.intent.json"); !os.IsNotExist(err) {
			t.Fatal("unsupported host wrote intent")
		}
	}
}

func TestEngineParentRefusesForeignOwner(t *testing.T) {
	directory := "/"
	if os.Geteuid() == 0 {
		directory = t.TempDir()
		if err := os.Chown(directory, 65534, -1); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chown(directory, 0, -1); err != nil {
				t.Error(err)
			}
		})
	}
	parent, err := openEngineParent(directory)
	if parent != nil {
		_ = parent.root.Close()
	}
	if err == nil {
		t.Fatal("foreign-owned parent accepted")
	}
}

func TestEngineInstalledFileOwnershipDrift(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing synthetic file owner requires root")
	}
	f := newInstallFixture(t)
	installed, err := f.install(context.Background(), emptyNamespace)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	name := filepath.Join(f.units, f.staged.files.UnitName())
	if err := os.Chown(name, 65534, -1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chown(name, 0, -1); err != nil {
			t.Error(err)
		}
	})
	if installed.Verify(context.Background(), f.now) == nil {
		t.Fatal("changed unit owner retained installation proof")
	}
}
