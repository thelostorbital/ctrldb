// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"os"
	"testing"
)

func TestMongoDataDirectoryCreationAndDrift(t *testing.T) {
	for _, fault := range []string{"none", "nonempty", "mode", "replacement", "closed"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			file, identity, err := createMongoDirectory(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if verifyMongoDirectory(root, file, identity, uid, gid, true) != nil {
				t.Fatal("new directory rejected")
			}
			switch fault {
			case "nonempty":
				err = root.WriteFile("mongod/database", []byte("synthetic data"), 0600)
			case "mode":
				err = root.Chmod("mongod", 0755)
			case "replacement":
				err = root.Rename("mongod", "original")
				if err == nil {
					err = root.Mkdir("mongod", 0700)
				}
			case "closed":
				err = file.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "none" && verifyMongoDirectory(root, file, identity, uid, gid, true) == nil {
				t.Fatal("unsafe initial directory admitted")
			}
			if fault == "nonempty" && verifyMongoDirectory(root, file, identity, uid, gid, false) != nil {
				t.Fatal("owned running data rejected")
			}
			if _, _, err := createMongoDirectory(root, uid, gid); err == nil {
				t.Fatal("existing directory adopted")
			}
		})
	}
}
func TestMongoDataDirectoryNeverChangesExistingTargets(t *testing.T) {
	for _, kind := range []string{"directory", "file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			switch kind {
			case "directory":
				err = root.Mkdir("mongod", 0755)
			case "file":
				err = root.WriteFile("mongod", []byte("preserve"), 0600)
			case "symlink":
				err = root.Mkdir("target", 0700)
				if err == nil {
					err = root.Symlink("target", "mongod")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := root.Lstat("mongod")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := createMongoDirectory(root, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil {
				t.Fatal("existing target accepted")
			}
			after, err := root.Lstat("mongod")
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() {
				t.Fatal("existing target changed")
			}
		})
	}
}
func TestMongoDataCreationRequiresStagingAndVolume(t *testing.T) {
	for _, inputs := range []*StagedMongoInputs{nil, {}, {inputs: &StagedInputs{}}} {
		if value, err := inputs.CreateDataDirectory(context.Background(), nil); err == nil || value != nil {
			t.Fatal("missing authority accepted")
		}
	}
}
