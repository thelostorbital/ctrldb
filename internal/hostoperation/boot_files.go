// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type bootFileState struct {
	name     string
	identity os.FileInfo
	mode     os.FileMode
	uid, gid uint32
	digest   string
}

// CheckConfigurationFiles reads only the fixed signed configuration paths. It
// checks the visible stack root, exact owners/modes, no symlink substitution,
// bounded contents and unchanged file identities across two passes. Secret
// bytes are cleared after hashing and never returned. This does not establish
// durable activation, release/runtime provenance, volume identity or TLS expiry;
// those checks remain separate prerequisites of the normal-operation guard.
func (s *SignedBootAuthorization) CheckConfigurationFiles(ctx context.Context, root *os.Root) error {
	_, err := s.retainConfigurationFiles(ctx, root)
	return err
}

// retainConfigurationFiles keeps the originally observed file and directory
// identities for a startup coordinator. It grants no execution authority.
func (s *SignedBootAuthorization) retainConfigurationFiles(ctx context.Context, root *os.Root) (*bootConfigurationCustody, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || root == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errBootAuthorization
	}
	verified, err := VerifyBootAuthorization(s.key, s.document, s.signature, walltime.Now())
	if err != nil || root.Name() != verified.grant.Configuration.StackDirectory || verifyVisibleBootRoot(root) != nil {
		return nil, errBootAuthorization
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return retainBootConfigurationFiles(ctx, root, verified.grant.Configuration, 10001, 10001)
}
func verifyVisibleBootRoot(root *os.Root) error {
	visible, err := os.Lstat(root.Name())
	if err != nil || !visible.IsDir() || visible.Mode() != os.ModeDir|0700 {
		return errBootAuthorization
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(visible, opened) || !hostfs.RootOwnedByCurrentUser(root) {
		return errBootAuthorization
	}
	return nil
}

// The container owner seam is private and exists for non-root filesystem tests.
// Production always requires native root and the pinned container UID/GID.
func checkBootConfigurationFiles(ctx context.Context, root *os.Root, configuration BootConfiguration, containerUID, containerGID uint32) error {
	_, err := retainBootConfigurationFiles(ctx, root, configuration, containerUID, containerGID)
	return err
}

type bootConfigurationCustody struct {
	mu     sync.Mutex
	root   *os.Root
	states []bootFileState
	failed bool
}

func retainBootConfigurationFiles(ctx context.Context, root *os.Root, configuration BootConfiguration, containerUID, containerGID uint32) (*bootConfigurationCustody, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || !configuration.valid() {
		return nil, errBootAuthorization
	}
	rootUID, rootGID := uint32(os.Geteuid()), uint32(os.Getegid())
	states := []bootFileState{}
	for _, name := range []string{".", "config", "engine", "secrets", "tls", "tls/mongod", "tls/pbm"} {
		entry := bootFileState{name: name, mode: os.ModeDir | 0700, uid: rootUID, gid: rootGID}
		if name == "tls/mongod" || name == "tls/pbm" {
			entry.mode = os.ModeDir | 0500
			entry.uid = containerUID
			entry.gid = containerGID
		}
		states = append(states, entry)
	}
	for _, file := range configuration.Files {
		uid, gid := containerUID, containerGID
		if strings.HasPrefix(file.Path, "engine/") {
			uid, gid = rootUID, rootGID
		}
		states = append(states, bootFileState{name: file.Path, mode: 0400, uid: uid, gid: gid, digest: file.SHA256})
	}
	custody := &bootConfigurationCustody{root: root, states: states}
	if custody.revalidate(ctx) != nil {
		return nil, errBootAuthorization
	}
	return custody, nil
}

// Any failed observation permanently invalidates this custody. A subsequent
// restoration cannot revive a startup attempt that already observed drift.
func (c *bootConfigurationCustody) revalidate(ctx context.Context) error {
	if c == nil {
		return errBootAuthorization
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func() error { c.failed = true; return errBootAuthorization }
	if c.failed || ctx == nil || ctx.Err() != nil || c.root == nil || len(c.states) == 0 || verifyVisibleBootRoot(c.root) != nil {
		return fail()
	}
	for range 2 {
		for i := range c.states {
			if ctx.Err() != nil || checkBootFile(c.root, &c.states[i]) != nil {
				return fail()
			}
		}
	}
	if ctx.Err() != nil || verifyVisibleBootRoot(c.root) != nil {
		return fail()
	}
	return nil
}
func checkBootFile(root *os.Root, expected *bootFileState) error {
	info, err := root.Lstat(expected.name)
	if err != nil || info.Mode() != expected.mode || (expected.identity != nil && !os.SameFile(info, expected.identity)) {
		return errBootAuthorization
	}
	file, err := root.Open(expected.name)
	if err != nil {
		return errBootAuthorization
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	uid, gid, ownerErr := hostfs.Owner(file)
	if err != nil || ownerErr != nil || !os.SameFile(info, opened) || opened.Mode() != expected.mode || uid != expected.uid || gid != expected.gid {
		return errBootAuthorization
	}
	if expected.digest != "" {
		if !opened.Mode().IsRegular() || opened.Size() < 1 || opened.Size() > 64<<10 {
			return errBootAuthorization
		}
		raw, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
		sum := sha256.Sum256(raw)
		size := len(raw)
		clear(raw)
		if err != nil || int64(size) != opened.Size() || hex.EncodeToString(sum[:]) != expected.digest {
			return errBootAuthorization
		}
	}
	after, err := root.Lstat(expected.name)
	uid, gid, ownerErr = hostfs.Owner(file)
	if err != nil || ownerErr != nil || !os.SameFile(info, after) || after.Mode() != expected.mode || after.Size() != info.Size() || uid != expected.uid || gid != expected.gid || file.Close() != nil {
		return errBootAuthorization
	}
	expected.identity = info
	return nil
}
