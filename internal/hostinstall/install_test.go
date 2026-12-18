// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sync"
	"testing"
)

func testRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
func TestInstallActivatesCompleteVerifiedBundle(t *testing.T) {
	root := testRoot(t)
	b := fixture(t).verified(t)
	result, err := InstallFirst(context.Background(), root, b)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Activated || !result.ActivationPossible {
		t.Fatal("activation not confirmed")
	}
	for name, want := range b.files {
		got, err := root.ReadFile("bin/" + name)
		if err != nil || string(got) != string(want) {
			t.Fatal("installed payload mismatch")
		}
		info, err := root.Stat("bin/" + name)
		if err != nil || uint32(info.Mode().Perm()) != b.modes[name] {
			t.Fatal("installed permissions mismatch")
		}
	}
	before, err := root.Readlink("bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallFirst(context.Background(), root, fixture(t).verified(t)); err == nil {
		t.Fatal("existing installation replaced")
	}
	after, err := root.Readlink("bin")
	if err != nil || before != after {
		t.Fatal("existing installation changed")
	}
}
func TestInstallInterruptionKeepsIncompleteReleaseInactive(t *testing.T) {
	for _, point := range []string{"before-create", "before-payload", "before-activation", "after-activation"} {
		t.Run(point, func(t *testing.T) {
			root := testRoot(t)
			b := fixture(t).verified(t)
			result, err := installFirst(context.Background(), root, b, func(stage string) error {
				if stage == point {
					return errors.New("interrupted")
				}
				return nil
			})
			if err == nil || result.Activated {
				t.Fatal("interruption reported success")
			}
			_, linkErr := root.Lstat("bin")
			if point == "after-activation" {
				if linkErr != nil || !result.ActivationPossible {
					t.Fatal("ambiguous activation hidden")
				}
				for name, want := range b.files {
					got, err := root.ReadFile("bin/" + name)
					if err != nil || string(got) != string(want) {
						t.Fatal("partial bundle activated")
					}
				}
			} else if !errors.Is(linkErr, fs.ErrNotExist) || result.ActivationPossible {
				t.Fatal("premature activation")
			}
			if point != "before-create" {
				if _, err := InstallFirst(context.Background(), root, b); err == nil {
					t.Fatal("blind retry adopted partial installation")
				}
			}
		})
	}
}
func TestInstallRefusesUnsafeRootExistingSymlinkAndCancellation(t *testing.T) {
	b := fixture(t).verified(t)
	t.Run("writable root", func(t *testing.T) {
		root := testRoot(t)
		dir, err := root.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dir.Close() }()
		if err := dir.Chmod(0777); err != nil {
			t.Fatal(err)
		}
		if _, err := InstallFirst(context.Background(), root, b); err == nil {
			t.Fatal("unsafe root accepted")
		}
	})
	t.Run("dangling link", func(t *testing.T) {
		root := testRoot(t)
		if err := root.Symlink("missing", "bin"); err != nil {
			t.Fatal(err)
		}
		if _, err := InstallFirst(context.Background(), root, b); err == nil {
			t.Fatal("existing link accepted")
		}
		target, err := root.Readlink("bin")
		if err != nil || target != "missing" {
			t.Fatal("existing link changed")
		}
	})
	t.Run("canceled", func(t *testing.T) {
		root := testRoot(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, err := InstallFirst(ctx, root, b)
		if err == nil || result.Directory != "" {
			t.Fatal("canceled installation wrote files")
		}
	})
}
func TestCompetingInstallersCannotReplaceWinner(t *testing.T) {
	root := testRoot(t)
	bundles := []Bundle{fixture(t).verified(t), fixture(t).verified(t)}
	var wg sync.WaitGroup
	results := make(chan Installation, 2)
	errs := make(chan error, 2)
	for _, b := range bundles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := InstallFirst(context.Background(), root, b)
			results <- r
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("got %d successful installations", successes)
	}
	for result := range results {
		if result.Activated {
			target, err := root.Readlink("bin")
			if err != nil || target != result.Directory {
				t.Fatal("winner replaced")
			}
		}
	}
}

func TestInspectRejectsInstalledTampering(t *testing.T) {
	for _, kind := range []string{"payload", "key", "mode", "symlink", "catalog", "signature"} {
		t.Run(kind, func(t *testing.T) {
			root := testRoot(t)
			b := fixture(t).verified(t)
			installed, err := InstallFirst(context.Background(), root, b)
			if err != nil {
				t.Fatal(err)
			}
			path := installed.Directory + "/ctrldb-agent"
			switch kind {
			case "payload":
				err = root.WriteFile(path, []byte("tampered"), 0750)
			case "key":
				err = root.WriteFile(installed.Directory+"/release-key.pem", fixture(t).public, 0640)
			case "mode":
				err = root.Chmod(path, 0777)
			case "symlink":
				if err = root.Remove(path); err == nil {
					err = root.Symlink("ctrldb-run", path)
				}
			case "catalog":
				err = root.WriteFile(installed.Directory+"/AGENT-CHECKSUMS.txt", []byte("tampered"), 0640)
			case "signature":
				err = root.WriteFile(installed.Directory+"/release-manifest.sig", []byte("tampered"), 0640)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Inspect(context.Background(), root, b.publicKey); err == nil {
				t.Fatal("installed tampering accepted")
			}
		})
	}
}
func TestInstallDoesNotClaimSuccessWhenActivationVerificationFails(t *testing.T) {
	root := testRoot(t)
	b := fixture(t).verified(t)
	result, err := installFirst(context.Background(), root, b, func(point string) error {
		if point == "after-activation" {
			return root.WriteFile("bin/ctrldb-agent", []byte("tampered after activation"), 0750)
		}
		return nil
	})
	if err == nil || result.Activated || !result.ActivationPossible {
		t.Fatal("unverified activation reported success")
	}
}

// Some test hosts prohibit setting special permission bits. Exercise their
// rejection directly while ordinary permission changes use real filesystem IO.
func TestInspectRejectsSpecialPermissionBits(t *testing.T) {
	for _, bit := range []os.FileMode{os.ModeSetuid, os.ModeSetgid, os.ModeSticky} {
		if exactPermissions(0750|bit, 0750) {
			t.Fatal("special permission accepted")
		}
	}
	if !exactPermissions(0750, 0750) || exactPermissions(0777, 0750) {
		t.Fatal("incorrect permission comparison")
	}
}

func TestInstallRefusesForeignOwnedRootBeforeCreation(t *testing.T) {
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
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	installation, err := InstallFirst(context.Background(), root, fixture(t).verified(t))
	if err == nil || err.Error() != "unsafe host installation directory" || installation.Directory != "" || installation.ActivationPossible {
		t.Fatal("foreign-owned parent reached installation")
	}
}

func TestInspectionRejectsChangedPayloadOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing synthetic file owner requires root")
	}
	root := testRoot(t)
	b := fixture(t).verified(t)
	installed, err := InstallFirst(context.Background(), root, b)
	if err != nil {
		t.Fatal(err)
	}
	name := installed.Directory + "/ctrldb-run"
	if err := root.Chown(name, 65534, -1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Chown(name, 0, -1); err != nil {
			t.Error(err)
		}
	})
	if _, err := Inspect(context.Background(), root, b.publicKey); err == nil {
		t.Fatal("foreign-owned executable accepted")
	}
}
