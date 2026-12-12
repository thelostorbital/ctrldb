// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

type InstallTarget struct {
	Path      string `json:"path"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}
type InstallReceipt struct {
	Schema        string        `json:"schema"`
	CatalogSHA256 string        `json:"catalogSHA256"`
	Target        InstallTarget `json:"target"`
	ObservedAt    time.Time     `json:"observedAt"`
}

// InstallAuthority must persist a single-use intent before allowing writes,
// freshly check the exclusive host claim before each mutation, and preserve
// known receipts even after interruption. Callbacks must not call the installer.
type InstallAuthority interface {
	BeforeInstall(context.Context, string, []InstallTarget) error
	Revalidate(context.Context) error
	RecordInstalled(context.Context, InstallReceipt) error
}

// Install copies only compiled-catalog executables from an already uploaded
// tree. It never runs package scripts, downloads, starts services, overwrites,
// adopts or removes files. Partial installation requires investigation.
func Install(ctx context.Context, sourceDirectory string, authority InstallAuthority) (*Installation, error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || !filepath.IsAbs(sourceDirectory) || filepath.Clean(sourceDirectory) != sourceDirectory || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errRuntime
	}
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil || c.Schema != "HostRuntimeCatalogV1" || c.Platform != "ubuntu-22.04/amd64" {
		return nil, errRuntime
	}
	source, err := os.OpenRoot(sourceDirectory)
	if err != nil {
		return nil, errRuntime
	}
	defer func() { _ = source.Close() }()
	target, err := os.OpenRoot("/")
	if err != nil {
		return nil, errRuntime
	}
	result, err := install(ctx, source, target, c.Executables, CatalogSHA256(), 0, 0, authority)
	if err != nil {
		_ = target.Close()
	}
	return result, err
}

func install(ctx context.Context, source, target *os.Root, files []executable, digest string, uid, gid uint32, a InstallAuthority) (*Installation, error) {
	if a == nil || source == nil || target == nil {
		return nil, errRuntime
	}
	verified, err := inspect(ctx, source, files, digest, uid, gid)
	if err != nil {
		return nil, errRuntime
	}
	info, err := target.Stat(".")
	if err != nil {
		return nil, errRuntime
	}
	state := &installation{root: target, rootInfo: info, uid: uid, gid: gid, digest: digest, directories: map[string]os.FileInfo{}}
	if state.directory(".", true) != nil {
		return nil, errRuntime
	}
	dirs := map[string]bool{}
	for _, file := range files {
		for d := path.Dir(strings.TrimPrefix(file.Path, "/")); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	names := make([]string, 0, len(dirs))
	for d := range dirs {
		names = append(names, d)
	}
	sort.Strings(names)
	var targets []InstallTarget
	for _, name := range names {
		if _, err := target.Lstat(name); os.IsNotExist(err) {
			targets = append(targets, InstallTarget{Path: "/" + name, Directory: true})
		} else if err != nil || state.directory(name, true) != nil {
			return nil, errRuntime
		}
	}
	for _, file := range files {
		if _, err := target.Lstat(strings.TrimPrefix(file.Path, "/")); !os.IsNotExist(err) {
			return nil, errRuntime
		}
		targets = append(targets, InstallTarget{Path: file.Path, Size: file.Size, SHA256: file.SHA256})
	}
	if verified.Revalidate(ctx) != nil || state.checkInstallDirectories(ctx) != nil {
		return nil, errRuntime
	}
	if a.BeforeInstall(ctx, digest, append([]InstallTarget(nil), targets...)) != nil {
		return nil, errRuntime
	}
	for _, item := range targets {
		if state.checkInstallDirectories(ctx) != nil || a.Revalidate(ctx) != nil || state.checkInstallDirectories(ctx) != nil {
			return nil, errRuntime
		}
		name := strings.TrimPrefix(item.Path, "/")
		if item.Directory {
			if target.Mkdir(name, 0755) != nil || syncRuntimeDirectory(target, path.Dir(name)) != nil || state.directory(name, true) != nil {
				return nil, errRuntime
			}
		} else {
			expected := executable{item.Path, item.Size, item.SHA256}
			if err := copyRuntimeFile(ctx, verified.state, state, expected, a); err != nil {
				return nil, err
			}
		}
		receipt := InstallReceipt{"HostRuntimeInstalledV1", digest, item, time.Now().UTC()}
		recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := a.RecordInstalled(recordCtx, receipt)
		cancel()
		if err != nil {
			return nil, errRuntime
		}
	}
	if a.Revalidate(ctx) != nil || state.checkInstallDirectories(ctx) != nil {
		return nil, errRuntime
	}
	return inspect(ctx, target, files, digest, uid, gid)
}
func (s *installation) checkInstallDirectories(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errRuntime
	}
	current, err := os.Lstat(s.root.Name())
	if err != nil || !os.SameFile(s.rootInfo, current) {
		return errRuntime
	}
	for name := range s.directories {
		if s.directory(name, false) != nil {
			return errRuntime
		}
	}
	return nil
}
func syncRuntimeDirectory(root *os.Root, name string) error {
	dir, err := root.Open(name)
	if err != nil {
		return errRuntime
	}
	defer func() { _ = dir.Close() }()
	if dir.Sync() != nil {
		return errRuntime
	}
	return nil
}
func copyRuntimeFile(ctx context.Context, source, target *installation, expected executable, a InstallAuthority) error {
	if _, err := source.verifyFile(ctx, expected); err != nil {
		return errRuntime
	}
	name := strings.TrimPrefix(expected.Path, "/")
	input, err := source.root.Open(name)
	if err != nil {
		return errRuntime
	}
	defer func() { _ = input.Close() }()
	return writeRuntimeFile(ctx, io.LimitReader(input, expected.Size+1), target, expected, a)
}

func writeRuntimeFile(ctx context.Context, input io.Reader, target *installation, expected executable, a InstallAuthority) error {
	name := strings.TrimPrefix(expected.Path, "/")
	// Keep incomplete or unverified bytes non-executable. Exclusive creation
	// refuses an existing file, including an equal-hash file or dangling symlink.
	output, err := target.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return errRuntime
	}
	defer func() { _ = output.Close() }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(output, h), &contextReader{ctx, input})
	if err != nil || n != expected.Size || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 || output.Sync() != nil || syncRuntimeDirectory(target.root, path.Dir(name)) != nil {
		return errRuntime
	}
	if a.Revalidate(ctx) != nil || target.checkInstallDirectories(ctx) != nil {
		return errRuntime
	}
	held, err := output.Stat()
	visible, visibleErr := target.root.Lstat(name)
	ownerUID, ownerGID, ownerErr := hostfs.Owner(output)
	if ownerErr != nil || ownerUID != target.uid || ownerGID != target.gid || err != nil || visibleErr != nil || !os.SameFile(held, visible) || !held.Mode().IsRegular() || held.Mode().Perm() != 0600 {
		return errRuntime
	}
	if output.Chmod(0755) != nil || output.Sync() != nil {
		return errRuntime
	}
	actual, err := target.verifyFile(ctx, expected)
	if err != nil || !os.SameFile(held, actual) {
		return errRuntime
	}
	return nil
}

// ValidInstallTargets admits exactly the compiled executables, optionally
// preceded by newly needed parent directories. It grants no write authority.
func ValidInstallTargets(targets []InstallTarget) bool {
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil {
		return false
	}
	allowed := map[string]bool{}
	for _, file := range c.Executables {
		for d := path.Dir(file.Path); d != "/"; d = path.Dir(d) {
			allowed[d] = true
		}
	}
	index := 0
	previous := ""
	for _, target := range targets {
		if target.Directory {
			if index != 0 || !allowed[target.Path] || target.Path <= previous || target.Size != 0 || target.SHA256 != "" {
				return false
			}
			previous = target.Path
			continue
		}
		if index >= len(c.Executables) {
			return false
		}
		expected := c.Executables[index]
		if target.Path != expected.Path || target.Size != expected.Size || target.SHA256 != expected.SHA256 {
			return false
		}
		index++
	}
	return index == len(c.Executables) && index > 0
}
