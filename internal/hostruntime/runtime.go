// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostruntime installs and verifies pinned Ubuntu runtime executables.
// Installation is create-only under an operation authority; nothing executes,
// replaces or removes an existing file. This is not a proof of
// active daemon isolation or a substitute for trusted OS and mount verification.
package hostruntime

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

//go:embed catalog.json
var catalogJSON []byte

var errRuntime = errors.New("pinned host runtime files unavailable or changed")

type executable struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type catalog struct {
	Schema                string `json:"schema"`
	Platform              string `json:"platform"`
	SigningKeyFingerprint string `json:"signingKeyFingerprint"`
	Packages              []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		URL     string `json:"url"`
		Size    int64  `json:"size"`
		SHA256  string `json:"sha256"`
	} `json:"packages"`
	Executables []executable `json:"executables"`
}
type Installation struct{ state *installation }
type installation struct {
	mu          sync.Mutex
	root        *os.Root
	rootInfo    os.FileInfo
	uid, gid    uint32
	digest      string
	files       []executable
	identities  []os.FileInfo
	directories map[string]os.FileInfo
	stamps      map[string]hostfs.Status // see stampAfterHash; nil always rehashes
	closed      bool
}

// CatalogJSON returns a detached packaging input. Its bytes are compiled into
// CtrlDB; caller-provided catalogs cannot authorize installed executables.
func CatalogJSON() []byte   { return append([]byte(nil), catalogJSON...) }
func CatalogSHA256() string { sum := sha256.Sum256(catalogJSON); return hex.EncodeToString(sum[:]) }
func (i *Installation) SHA256() string {
	if i == nil || i.state == nil {
		return ""
	}
	return i.state.digest
}
func Inspect(ctx context.Context) (*Installation, error) {
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errRuntime
	}
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil || c.Schema != "HostRuntimeCatalogV1" || c.Platform != "ubuntu-22.04/amd64" || len(c.Executables) == 0 {
		return nil, errRuntime
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, errRuntime
	}
	result, err := inspect(ctx, root, c.Executables, CatalogSHA256(), 0, 0)
	if err != nil {
		_ = root.Close()
	}
	return result, err
}
func inspect(ctx context.Context, root *os.Root, files []executable, digest string, uid, gid uint32) (*Installation, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || len(files) == 0 {
		return nil, errRuntime
	}
	info, err := root.Stat(".")
	if err != nil {
		return nil, errRuntime
	}
	s := &installation{root: root, rootInfo: info, uid: uid, gid: gid, digest: digest, files: append([]executable(nil), files...), directories: make(map[string]os.FileInfo), stamps: make(map[string]hostfs.Status)}
	if s.directory(".", true) != nil {
		return nil, errRuntime
	}
	previous := ""
	for _, file := range s.files {
		if file.Path <= previous || !strings.HasPrefix(file.Path, "/usr/") || path.Clean(file.Path) != file.Path || file.Size < 1 || file.Size > 128<<20 || len(file.SHA256) != 64 {
			return nil, errRuntime
		}
		previous = file.Path
		if _, err := hex.DecodeString(file.SHA256); err != nil {
			return nil, errRuntime
		}
		current := ""
		for _, part := range strings.Split(strings.TrimPrefix(path.Dir(file.Path), "/"), "/") {
			current = path.Join(current, part)
			if s.directory(current, true) != nil {
				return nil, errRuntime
			}
		}
		identity, err := s.verifyFile(ctx, file)
		if err != nil {
			return nil, err
		}
		s.identities = append(s.identities, identity)
	}
	result := &Installation{state: s}
	if result.Revalidate(ctx) != nil {
		return nil, errRuntime
	}
	return result, nil
}
func (s *installation) directory(name string, first bool) error {
	info, err := s.root.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errRuntime
	}
	file, err := s.root.Open(name)
	if err != nil {
		return errRuntime
	}
	defer func() { _ = file.Close() }()
	actual, statErr := file.Stat()
	uid, gid, ownerErr := hostfs.Owner(file)
	if statErr != nil || ownerErr != nil || uid != s.uid || gid != s.gid || !os.SameFile(info, actual) {
		return errRuntime
	}
	if !first && !os.SameFile(s.directories[name], info) {
		return errRuntime
	}
	s.directories[name] = info
	return nil
}
func (s *installation) verifyFile(ctx context.Context, expected executable) (os.FileInfo, error) {
	if ctx.Err() != nil {
		return nil, errRuntime
	}
	name := strings.TrimPrefix(expected.Path, "/")
	info, err := s.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0755 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() != expected.Size {
		return nil, errRuntime
	}
	file, err := s.root.Open(name)
	if err != nil {
		return nil, errRuntime
	}
	defer func() { _ = file.Close() }()
	opened, statErr := file.Stat()
	uid, gid, ownerErr := hostfs.Owner(file)
	before, beforeErr := hostfs.Observe(file)
	if statErr != nil || ownerErr != nil || beforeErr != nil || uid != s.uid || gid != s.gid || !os.SameFile(info, opened) {
		return nil, errRuntime
	}
	stamp := s.stamps[expected.Path]
	delete(s.stamps, expected.Path)
	reused := stamp != (hostfs.Status{}) && stamp == before
	started := time.Now()
	n, digest, readErr := expected.Size, expected.SHA256, error(nil)
	if !reused {
		h := sha256.New()
		n, readErr = io.Copy(h, io.LimitReader(&contextReader{ctx, file}, expected.Size+1))
		digest = hex.EncodeToString(h.Sum(nil))
	}
	after, statErr := file.Stat()
	afterUID, afterGID, afterOwnerErr := hostfs.Owner(file)
	status, statusErr := hostfs.Observe(file)
	closeErr := file.Close()
	current, pathErr := s.root.Lstat(name)
	if afterOwnerErr != nil || afterUID != s.uid || afterGID != s.gid || readErr != nil || statErr != nil || statusErr != nil || status != before || closeErr != nil || pathErr != nil || ctx.Err() != nil || n != expected.Size || digest != expected.SHA256 || !os.SameFile(info, after) || !os.SameFile(info, current) || after.Mode() != info.Mode() || after.Size() != info.Size() || current.Mode() != info.Mode() {
		return nil, errRuntime
	}
	if s.stamps != nil {
		if !reused {
			stamp = stampAfterHash(before, status, started)
		}
		if stamp != (hostfs.Status{}) {
			s.stamps[expected.Path] = stamp
		}
	}
	return info, nil
}
func (i *Installation) Revalidate(ctx context.Context) error {
	if i == nil || i.state == nil || ctx == nil || ctx.Err() != nil {
		return errRuntime
	}
	s := i.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errRuntime
	}
	info, err := os.Lstat(s.root.Name())
	if err != nil || !os.SameFile(info, s.rootInfo) {
		return errRuntime
	}
	for name := range s.directories {
		if s.directory(name, false) != nil {
			return errRuntime
		}
	}
	for n, file := range s.files {
		info, err := s.verifyFile(ctx, file)
		if err != nil || !os.SameFile(info, s.identities[n]) {
			return errRuntime
		}
	}
	return nil
}
func (i *Installation) Close() {
	if i == nil || i.state == nil {
		return
	}
	s := i.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		_ = s.root.Close()
	}
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}
