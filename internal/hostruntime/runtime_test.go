// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func runtimeFixture(t *testing.T) (*os.Root, []executable) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "usr/bin"), 0755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	var files []executable
	for _, name := range []string{"containerd", "dockerd"} {
		data := []byte("synthetic executable fixture " + name)
		sum := sha256.Sum256(data)
		if err := root.WriteFile("usr/bin/"+name, data, 0755); err != nil {
			t.Fatal(err)
		}
		files = append(files, executable{"/usr/bin/" + name, int64(len(data)), hex.EncodeToString(sum[:])})
	}
	return root, files
}
func inspectFixture(t *testing.T, root *os.Root, files []executable) *Installation {
	t.Helper()
	i, err := inspect(context.Background(), root, files, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i.Close)
	return i
}
func TestRuntimePinsBytesPathsAndOwnership(t *testing.T) {
	root, files := runtimeFixture(t)
	i := inspectFixture(t, root, files)
	if i.SHA256() != strings.Repeat("a", 64) || i.Revalidate(context.Background()) != nil {
		t.Fatal("runtime verification failed")
	}
	files[0].Path = "/usr/bin/unrelated"
	if i.Revalidate(context.Background()) != nil {
		t.Fatal("caller mutated pinned catalog")
	}
	copied := *i
	i.Close()
	if copied.Revalidate(context.Background()) == nil {
		t.Fatal("copy retained closed proof")
	}
}
func TestRuntimeInitialRejections(t *testing.T) {
	for _, fault := range []string{"missing", "hash", "mode", "symlink", "directory symlink", "wrong uid", "wrong gid", "traversal", "oversize", "unordered", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, files := runtimeFixture(t)
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var err error
			switch fault {
			case "missing":
				err = root.Remove("usr/bin/containerd")
			case "hash":
				files[0].SHA256 = strings.Repeat("0", 64)
			case "mode":
				err = root.Chmod("usr/bin/containerd", 0777)
			case "symlink":
				if err = root.Remove("usr/bin/containerd"); err == nil {
					err = root.Symlink("dockerd", "usr/bin/containerd")
				}
			case "directory symlink":
				if err = root.Rename("usr/bin", "usr/replaced"); err == nil {
					err = root.Symlink("replaced", "usr/bin")
				}
			case "wrong uid":
				uid++
			case "wrong gid":
				gid++
			case "traversal":
				files[0].Path = "/usr/../usr/bin/containerd"
			case "oversize":
				files[0].Size = 129 << 20
			case "unordered":
				files[0], files[1] = files[1], files[0]
			case "canceled":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if i, err := inspect(ctx, root, files, strings.Repeat("a", 64), uid, gid); err == nil || i != nil {
				t.Fatal("unsafe runtime accepted")
			}
		})
	}
}

// Each drift is refused whether or not the earlier hashes may be reused.
func TestRuntimeRevalidationRejectsDrift(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		for _, fault := range []string{"contents", "same-size contents", "replacement", "parent replacement", "permissions", "missing", "cancel"} {
			t.Run(fault+map[bool]string{true: " after reuse"}[reuse], func(t *testing.T) {
				root, files := runtimeFixture(t)
				if reuse {
					settleHashes(t)
				}
				i := inspectFixture(t, root, files)
				if reused := len(i.state.stamps) == len(files); reused != reuse || (!reuse && len(i.state.stamps) != 0) {
					t.Fatal("hash reuse", len(i.state.stamps))
				}
				runtimeDrift(t, root, i, fault)
			})
		}
	}
}
func runtimeDrift(t *testing.T, root *os.Root, i *Installation, fault string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var err error
	switch fault {
	case "contents":
		err = root.WriteFile("usr/bin/containerd", []byte("tampered"), 0755)
	case "same-size contents":
		var f *os.File
		f, err = root.OpenFile("usr/bin/containerd", os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteAt([]byte("S"), 0)
			_ = f.Close()
		}
	case "replacement":
		var data []byte
		data, err = root.ReadFile("usr/bin/containerd")
		if err == nil {
			err = root.Rename("usr/bin/containerd", "usr/bin/old")
		}
		if err == nil {
			err = root.WriteFile("usr/bin/containerd", data, 0755)
		}
	case "parent replacement":
		err = root.Rename("usr/bin", "usr/old")
		if err == nil {
			err = root.Mkdir("usr/bin", 0755)
		}
	case "permissions":
		err = root.Chmod("usr/bin", 0777)
	case "missing":
		err = root.Remove("usr/bin/dockerd")
	case "cancel":
		cancel()
	}
	if err != nil {
		t.Fatal(err)
	}
	if i.Revalidate(ctx) == nil {
		t.Fatal("drift retained runtime proof")
	}
}

// settleHashes lets fixture files written just now be reused after hashing;
// call it after writing them. Tests in this package never run in parallel.
func settleHashes(t *testing.T) {
	t.Helper()
	saved := hashSettle
	hashSettle = 50 * time.Millisecond
	t.Cleanup(func() { hashSettle = saved })
	time.Sleep(100 * time.Millisecond)
}
func TestCompiledCatalogIsDetachedAndComplete(t *testing.T) {
	data := CatalogJSON()
	var c catalog
	if json.Unmarshal(data, &c) != nil || c.Schema != "HostRuntimeCatalogV1" || len(c.Packages) != 3 {
		t.Fatal("invalid compiled package catalog")
	}
	found := map[string]bool{}
	for _, e := range c.Executables {
		found[e.Path] = true
	}
	for _, name := range []string{"/usr/bin/dockerd", "/usr/bin/containerd", "/usr/bin/containerd-shim-runc-v2", "/usr/bin/runc", "/usr/libexec/docker/docker-init"} {
		if !found[name] {
			t.Fatalf("missing runtime dependency %s", name)
		}
	}
	data[0] = 'x'
	if CatalogJSON()[0] == 'x' {
		t.Fatal("caller changed compiled catalog")
	}
}
func TestProductionRuntimeRefusesUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported runtime; requires actual pinned packages")
	}
	if i, err := Inspect(context.Background()); err == nil || i != nil {
		t.Fatal("unsupported production runtime accepted")
	}
}

// Opt-in: actual official package bytes extracted into a private local tree.
// This proves the compiled hashes match the vendor artifacts, not Linux boot,
// dynamic-library compatibility, root ownership or execution correctness.
func TestVendorRuntimePackageBytes(t *testing.T) {
	directory := os.Getenv("CTRLDB_RUNTIME_PACKAGE_ROOT")
	if directory == "" {
		t.Skip("no verified vendor package tree supplied")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var c catalog
	if err := json.Unmarshal(CatalogJSON(), &c); err != nil {
		t.Fatal(err)
	}
	i, err := inspect(context.Background(), root, c.Executables, CatalogSHA256(), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	if err := i.Revalidate(context.Background()); err != nil {
		t.Fatal(err)
	}
}
