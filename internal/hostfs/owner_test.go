// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerReadsActualDescriptorAndRejectsClosed(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "owned"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	uid, gid, err := Owner(file)
	if err != nil || uid != uint32(os.Geteuid()) || gid != uint32(os.Getegid()) {
		t.Fatalf("ownership: %d %d %v", uid, gid, err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Owner(file); err == nil {
		t.Fatal("closed descriptor accepted")
	}
	if _, _, err := Owner(nil); err == nil {
		t.Fatal("nil descriptor accepted")
	}
}

func TestCurrentOwnershipChecksRealForeignRoot(t *testing.T) {
	file, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	uid, _, err := Owner(file)
	if err != nil {
		t.Fatal(err)
	}
	want := uid == uint32(os.Geteuid())
	if OwnedByCurrentUser(file) != want {
		t.Fatal("descriptor ownership differs")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if RootOwnedByCurrentUser(root) != want {
		t.Fatal("root ownership differs")
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if RootOwnedByCurrentUser(root) || RootOwnedByCurrentUser(nil) || OwnedByCurrentUser(nil) {
		t.Fatal("unavailable ownership accepted")
	}
}

func TestDevicesObserveOpenedFileAndRejectClosed(t *testing.T) {
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	device, raw, err := Devices(root)
	if err != nil || device == 0 || raw != 0 {
		t.Fatalf("directory devices: %d %d %v", device, raw, err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Devices(root); err == nil {
		t.Fatal("closed descriptor accepted")
	}
	if _, _, err := Devices(nil); err == nil {
		t.Fatal("nil descriptor accepted")
	}
}
