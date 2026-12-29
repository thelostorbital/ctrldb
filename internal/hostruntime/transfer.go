// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostruntime

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

// Payload retains a reviewed local tree. It contains no mutation authority;
// remote staging independently verifies every byte against its compiled catalog.
// Review it before cloud creation, retain it through transfer, and then close it.
type Payload struct {
	source *Installation
	size   int64
}

func SourceDirectory(stack string) (string, error) {
	if filepath.Dir(stack) != "/opt" || filepath.Clean(stack) != stack || !hostlayout.ValidStackName(filepath.Base(stack)) {
		return "", errRuntime
	}
	return filepath.Join(stack, ".runtime-"+CatalogSHA256()), nil
}

func ReviewPayload(ctx context.Context, directory string) (*Payload, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errRuntime
	}
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil || len(c.Executables) == 0 {
		return nil, errRuntime
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errRuntime
	}
	checked, err := inspect(ctx, root, c.Executables, CatalogSHA256(), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	var size int64
	for _, file := range c.Executables {
		size += file.Size
	}
	return &Payload{checked, size}, nil
}

// TransferSize is the exact concatenated payload length from the compiled catalog.
func TransferSize() int64 {
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil {
		return 0
	}
	var size int64
	for _, file := range c.Executables {
		if file.Size < 1 || file.Size > 128<<20 {
			return 0
		}
		size += file.Size
	}
	if size > 512<<20 {
		return 0
	}
	return size
}
func (p *Payload) Revalidate(ctx context.Context) error {
	if p == nil || p.source == nil {
		return errRuntime
	}
	return p.source.Revalidate(ctx)
}

func (p *Payload) SHA256() string {
	if p == nil || p.source == nil {
		return ""
	}
	return p.source.SHA256()
}
func (p *Payload) Size() int64 {
	if p == nil || p.source == nil {
		return 0
	}
	return p.size
}
func (p *Payload) Close() {
	if p != nil && p.source != nil {
		p.source.Close()
	}
}

// WriteTo sends only the fixed, compiled file order; no archive entry or
// caller-controlled path crosses the stream. Caller must close a blocked output
// on cancellation (the SSH transport does this). No executables are run.
func (p *Payload) WriteTo(ctx context.Context, output io.Writer) error {
	if p == nil || p.source == nil || output == nil || p.source.Revalidate(ctx) != nil {
		return errRuntime
	}
	s := p.source.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || ctx == nil || ctx.Err() != nil {
		return errRuntime
	}
	for _, file := range s.files {
		if _, err := s.verifyFile(ctx, file); err != nil {
			return errRuntime
		}
		input, err := s.root.Open(strings.TrimPrefix(file.Path, "/"))
		if err != nil {
			return errRuntime
		}
		n, copyErr := io.Copy(output, io.LimitReader(&contextReader{ctx, input}, file.Size))
		closeErr := input.Close()
		if copyErr != nil || closeErr != nil || n != file.Size || ctx.Err() != nil {
			return errRuntime
		}
		if _, err := s.verifyFile(ctx, file); err != nil {
			return errRuntime
		}
	}
	return nil
}

// Receive stages the fixed catalog in an already exclusively created empty
// root. The native caller must authenticate the original VM, persist its intent,
// keep ownership current, and preserve all partial files after any failure.
// This creates a source tree only; installation into /usr remains a later claim.
func Receive(ctx context.Context, root *os.Root, input io.Reader, a InstallAuthority) (*Installation, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errRuntime
	}
	var c catalog
	if json.Unmarshal(catalogJSON, &c) != nil || c.Schema != "HostRuntimeCatalogV1" || c.Platform != "ubuntu-22.04/amd64" {
		return nil, errRuntime
	}
	return receive(ctx, root, input, c.Executables, CatalogSHA256(), 0, 0, a)
}

func receive(ctx context.Context, root *os.Root, input io.Reader, files []executable, digest string, uid, gid uint32, a InstallAuthority) (*Installation, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || input == nil || a == nil || len(files) == 0 {
		return nil, errRuntime
	}
	info, err := root.Stat(".")
	if err != nil {
		return nil, errRuntime
	}
	state := &installation{root: root, rootInfo: info, uid: uid, gid: gid, digest: digest, directories: map[string]os.FileInfo{}}
	if state.directory(".", true) != nil {
		return nil, errRuntime
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, errRuntime
	}
	entries, readErr := directory.ReadDir(1)
	closeErr := directory.Close()
	if len(entries) != 0 || readErr != io.EOF || closeErr != nil {
		return nil, errRuntime
	}
	previous := ""
	dirs := map[string]bool{}
	for _, file := range files {
		if file.Path <= previous || !strings.HasPrefix(file.Path, "/usr/") || path.Clean(file.Path) != file.Path || file.Size < 1 || file.Size > 128<<20 || len(file.SHA256) != 64 {
			return nil, errRuntime
		}
		previous = file.Path
		for d := path.Dir(strings.TrimPrefix(file.Path, "/")); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	names := make([]string, 0, len(dirs))
	for name := range dirs {
		names = append(names, name)
	}
	sort.Strings(names)
	targets := make([]InstallTarget, 0, len(names)+len(files))
	for _, name := range names {
		targets = append(targets, InstallTarget{Path: "/" + name, Directory: true})
	}
	for _, file := range files {
		targets = append(targets, InstallTarget{Path: file.Path, Size: file.Size, SHA256: file.SHA256})
	}
	if a.BeforeInstall(ctx, digest, append([]InstallTarget(nil), targets...)) != nil {
		return nil, errRuntime
	}
	for _, target := range targets {
		if a.Revalidate(ctx) != nil || state.checkInstallDirectories(ctx) != nil {
			return nil, errRuntime
		}
		if target.Directory {
			name := strings.TrimPrefix(target.Path, "/")
			if root.Mkdir(name, 0755) != nil || syncRuntimeDirectory(root, path.Dir(name)) != nil || state.directory(name, true) != nil {
				return nil, errRuntime
			}
		} else {
			expected := executable{target.Path, target.Size, target.SHA256}
			if writeRuntimeFile(ctx, io.LimitReader(input, target.Size), state, expected, a) != nil {
				return nil, errRuntime
			}
		}
		recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := a.RecordInstalled(recordCtx, InstallReceipt{"HostRuntimeStagedV1", digest, target, time.Now().UTC()})
		cancel()
		if err != nil {
			return nil, errRuntime
		}
	}
	var extra [1]byte
	n, err := (&contextReader{ctx, input}).Read(extra[:])
	if n != 0 || err != io.EOF || a.Revalidate(ctx) != nil || state.checkInstallDirectories(ctx) != nil {
		return nil, errRuntime
	}
	return inspect(ctx, root, files, digest, uid, gid)
}
