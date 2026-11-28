// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

var errInstalledDrift = errors.New("installed host release changed")

// RevalidateInstalled rereads every installed byte against this independently
// verified, immutable bundle. It does not reuse a previous filesystem observation
// or adopt installed metadata as authority. A bounded buffer avoids constructing
// and copying a second bundle on every continuous-claim revalidation.
// As with Inspect, the caller must separately retain the operation lock and
// verify executable identity immediately before dispatch.
func (b Bundle) RevalidateInstalled(ctx context.Context, root *os.Root, trustedKey []byte) error {
	if ctx == nil || ctx.Err() != nil || root == nil || !hashPattern.MatchString(b.digest) || len(b.files) < 3 || !bytes.Equal(b.publicKey, trustedKey) || !safeRevalidationRoot(root) {
		return errInstalledDrift
	}
	target, err := root.Readlink("bin")
	if err != nil || target != ".release-"+b.digest {
		return errInstalledDrift
	}
	before, err := root.Lstat(target)
	if err != nil || !before.IsDir() || !exactPermissions(before.Mode(), 0700) {
		return errInstalledDrift
	}
	release, err := root.OpenRoot(target)
	if err != nil {
		return errInstalledDrift
	}
	defer func() { _ = release.Close() }()
	opened, err := release.Stat(".")
	if err != nil || !os.SameFile(before, opened) || !hostfs.RootOwnedByCurrentUser(release) {
		return errInstalledDrift
	}
	buffer := make([]byte, 32<<10)
	for _, metadata := range []struct {
		name string
		data []byte
	}{
		{"release-manifest.json", b.manifest},
		{"release-manifest.sig", b.signature},
		{"release-key.pem", b.publicKey},
	} {
		if compareInstalledFile(ctx, release, metadata.name, metadata.data, 0640, buffer) != nil {
			return errInstalledDrift
		}
	}
	for _, name := range b.names() {
		if compareInstalledFile(ctx, release, name, b.files[name], os.FileMode(b.modes[name]), buffer) != nil {
			return errInstalledDrift
		}
	}
	afterTarget, linkErr := root.Readlink("bin")
	after, statErr := root.Lstat(target)
	if ctx.Err() != nil || linkErr != nil || statErr != nil || afterTarget != target || !os.SameFile(before, after) || !after.IsDir() || !exactPermissions(after.Mode(), 0700) || !hostfs.RootOwnedByCurrentUser(release) || !safeRevalidationRoot(root) {
		return errInstalledDrift
	}
	return nil
}

func safeRevalidationRoot(root *os.Root) bool {
	info, err := root.Stat(".")
	return err == nil && info.IsDir() && info.Mode().Perm()&0022 == 0 && hostfs.RootOwnedByCurrentUser(root)
}

func compareInstalledFile(ctx context.Context, root *os.Root, name string, expected []byte, mode os.FileMode, buffer []byte) error {
	if ctx.Err() != nil || len(expected) == 0 || len(buffer) == 0 {
		return errInstalledDrift
	}
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || !exactPermissions(before.Mode(), mode) || before.Size() != int64(len(expected)) {
		return errInstalledDrift
	}
	file, err := root.Open(name)
	if err != nil {
		return errInstalledDrift
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !hostfs.OwnedByCurrentUser(file) {
		return errInstalledDrift
	}
	// Two complete passes inside one stat bracket. Modification times can be
	// coarser than a write (a Linux kernel tick), so an in-place rewrite of
	// bytes already compared may leave size and mtime unchanged; the second
	// pass re-reads every byte after any change made during the first.
	for pass := 0; pass < 2; pass++ {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return errInstalledDrift
		}
		for offset := 0; offset < len(expected); {
			chunk := buffer[:min(len(buffer), len(expected)-offset)]
			if ctx.Err() != nil {
				return errInstalledDrift
			}
			n, err := io.ReadFull(file, chunk)
			if err != nil || n != len(chunk) || !bytes.Equal(chunk, expected[offset:offset+n]) {
				return errInstalledDrift
			}
			offset += n
		}
		// Exact EOF rejects growth, including growth after the initial size check.
		if n, readErr := file.Read(buffer[:1]); n != 0 || readErr != io.EOF {
			return errInstalledDrift
		}
	}
	after, statErr := root.Lstat(name)
	openedAfter, openedErr := file.Stat()
	if ctx.Err() != nil || statErr != nil || openedErr != nil || !os.SameFile(before, after) || !os.SameFile(before, openedAfter) || !after.Mode().IsRegular() || !exactPermissions(after.Mode(), mode) || after.Size() != int64(len(expected)) || !before.ModTime().Equal(after.ModTime()) || !exactPermissions(openedAfter.Mode(), mode) || openedAfter.Size() != int64(len(expected)) || !before.ModTime().Equal(openedAfter.ModTime()) || !hostfs.OwnedByCurrentUser(file) {
		return errInstalledDrift
	}
	return nil
}
