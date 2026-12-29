// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNamespaceFilesystemRejectsOverridesAndIndirectActivation(t *testing.T) {
	names := []string{"ctrldb-example-containerd.service", "ctrldb-example-engine.service"}
	for _, mode := range []string{"unit", "global drop-in", "prefix drop-in", "unit drop-in", "dependencies", "enabled", "alias", "writable"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			if err := verifyUnitFiles(context.Background(), []string{root}, names); err != nil {
				t.Fatal(err)
			}
			var err error
			switch mode {
			case "unit":
				err = os.WriteFile(filepath.Join(root, names[1]), []byte("synthetic existing"), 0600)
			case "global drop-in":
				err = os.Mkdir(filepath.Join(root, "service.d"), 0700)
			case "prefix drop-in":
				err = os.Mkdir(filepath.Join(root, "ctrldb-.service.d"), 0700)
			case "unit drop-in":
				err = os.Mkdir(filepath.Join(root, names[1]+".d"), 0700)
			case "dependencies":
				err = os.Mkdir(filepath.Join(root, names[1]+".wants"), 0700)
			case "enabled":
				dir := filepath.Join(root, "multi-user.target.wants")
				err = os.Mkdir(dir, 0700)
				if err == nil {
					err = os.Symlink("../"+names[1], filepath.Join(dir, names[1]))
				}
			case "alias":
				err = os.Symlink(names[1], filepath.Join(root, "unrelated-alias.service"))
			case "writable":
				err = os.Chmod(root, 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			if verifyUnitFiles(context.Background(), []string{root}, names) == nil {
				t.Fatal("existing systemd influence accepted")
			}
		})
	}
}
func TestNamespaceFilesystemDoesNotConfuseUnrelatedUnitsWithTarget(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "unrelated.service"), []byte("synthetic existing"), 0600); err != nil {
		t.Fatal(err)
	}
	names := []string{"ctrldb-example-containerd.service", "ctrldb-example-engine.service"}
	if err := verifyUnitFiles(context.Background(), []string{root, filepath.Join(root, "absent")}, names); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if verifyUnitFiles(ctx, []string{root}, names) == nil {
		t.Fatal("canceled filesystem discovery accepted")
	}
}
