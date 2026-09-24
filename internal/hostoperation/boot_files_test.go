// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func bootFilesFixture(t *testing.T) (*os.Root, BootConfiguration) {
	t.Helper()
	grant, _, _, _ := bootAuthorizationFixture(t)
	config := grant.Configuration
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.Chmod(root.Name(), 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"config", "engine", "secrets", "tls", "tls/mongod", "tls/pbm"} {
		if err := root.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := host.RenderStack(netip.MustParseAddr(config.PrivateAddress), config.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for i, file := range config.Files {
		data := []byte("synthetic-private-file")
		switch file.Path {
		case "config/mongod.json":
			data = stack.MongodJSON()
		case "engine/containerd.toml":
			data = engine.ContainerdTOML()
		case "engine/daemon.json":
			data = engine.DaemonJSON()
		}
		sum := sha256.Sum256(data)
		config.Files[i].SHA256 = hex.EncodeToString(sum[:])
		if err := root.WriteFile(file.Path, data, 0400); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"tls/mongod", "tls/pbm"} {
		if err := root.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Chmod(dir, 0700) })
	}
	return root, config
}
func TestBootConfigurationFilesVerifyProtectedFilesystem(t *testing.T) {
	root, config := bootFilesFixture(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if err := checkBootConfigurationFiles(context.Background(), root, config, uid, gid); err != nil {
		t.Fatal(err)
	}
	if verifyVisibleBootRoot(root) != nil {
		t.Fatal("visible root rejected")
	}
	if _, err := root.Lstat("host.boot.result.json"); !os.IsNotExist(err) {
		t.Fatal("read-only observation wrote a record")
	}
}
func TestBootConfigurationFilesRefuseTamperingWithoutRepair(t *testing.T) {
	for _, fault := range []string{"file missing", "changed content", "file writable", "file symlink", "directory symlink", "directory writable", "wrong container owner", "oversize", "zero length", "canceled", "root replaced"} {
		t.Run(fault, func(t *testing.T) {
			root, config := bootFilesFixture(t)
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const name = "secrets/pbm-agent.yaml"
			var err error
			switch fault {
			case "file missing":
				err = root.Remove(name)
			case "changed content":
				err = root.Chmod(name, 0600)
				if err == nil {
					err = root.WriteFile(name, []byte("changed"), 0600)
				}
				if err == nil {
					err = root.Chmod(name, 0400)
				}
			case "file writable":
				err = root.Chmod(name, 0600)
			case "file symlink":
				err = root.Rename(name, "secrets/original")
				if err == nil {
					err = root.Symlink("original", name)
				}
			case "directory symlink":
				err = root.Rename("secrets", "original-secrets")
				if err == nil {
					err = root.Symlink("original-secrets", "secrets")
				}
			case "directory writable":
				err = root.Chmod("engine", 0777)
			case "wrong container owner":
				uid++
			case "oversize", "zero length":
				size := 0
				if fault == "oversize" {
					size = (64 << 10) + 1
				}
				data := make([]byte, size)
				sum := sha256.Sum256(data)
				config.Files[4].SHA256 = hex.EncodeToString(sum[:])
				err = root.Chmod(name, 0600)
				if err == nil {
					err = root.WriteFile(name, data, 0600)
				}
				if err == nil {
					err = root.Chmod(name, 0400)
				}
			case "canceled":
				cancel()
			case "root replaced":
				old := root.Name() + "-original"
				err = os.Rename(root.Name(), old)
				if err == nil {
					err = os.Mkdir(root.Name(), 0700)
				}
				t.Cleanup(func() { _ = os.Remove(root.Name()); _ = os.Rename(old, root.Name()) })
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "root replaced" {
				if verifyVisibleBootRoot(root) == nil {
					t.Fatal("detached original root passed visible-root check")
				}
				return
			}
			if checkBootConfigurationFiles(ctx, root, config, uid, gid) == nil {
				t.Fatal("changed filesystem accepted", fault)
			}
			if fault == "file writable" {
				info, err := root.Lstat(name)
				if err != nil || info.Mode() != 0600 {
					t.Fatal("checker repaired permissions")
				}
			}
		})
	}
}
func TestBootFileSecondPassRejectsSameBytesReplacement(t *testing.T) {
	root, config := bootFilesFixture(t)
	file := config.Files[4]
	state := bootFileState{name: file.Path, mode: 0400, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()), digest: file.SHA256}
	if checkBootFile(root, &state) != nil {
		t.Fatal("first observation failed")
	}
	if err := root.Rename(file.Path, file.Path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(file.Path, []byte("synthetic-private-file"), 0400); err != nil {
		t.Fatal(err)
	}
	if checkBootFile(root, &state) == nil {
		t.Fatal("replacement file retained original observation")
	}
}
func TestBootConfigurationFileNativeGate(t *testing.T) {
	grant, pub, key, now := bootAuthorizationFixture(t)
	raw, sig := signBootFixture(t, grant, key)
	proof, err := VerifyBootAuthorization(pub, raw, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	if proof.CheckConfigurationFiles(context.Background(), nil) != errBootAuthorization {
		t.Fatal("missing root admitted")
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported native runtime")
	}
	root, err := os.OpenRoot(filepath.Clean(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if proof.CheckConfigurationFiles(context.Background(), root) != errBootAuthorization {
		t.Fatal("unsupported host admitted")
	}
}
