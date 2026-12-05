// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"io/fs"
	"os"
	"strings"
)

// Installation identifies the exclusively created directory even on failure.
// ActivationPossible means activation was attempted: callers must inspect the
// actual bin link before deciding whether the host can execute this release.
type Installation struct {
	Digest             string
	Directory          string
	Activated          bool
	ActivationPossible bool
}

// InstallFirst operates only below an already opened, administrator-owned stack
// directory. The privileged bootstrap must establish that ownership before
// calling it. Group/other-writable roots are rejected. It never replaces a bin
// entry or resumes an earlier staging directory. Failed installations are kept
// for evidence-based reconciliation, never recursively removed or retried.
func InstallFirst(ctx context.Context, root *os.Root, bundle Bundle) (Installation, error) {
	return installFirst(ctx, root, bundle, nil)
}

// boundary is a test-only interruption seam, never a caller-supplied executor.
func installFirst(ctx context.Context, root *os.Root, bundle Bundle, boundary func(string) error) (Installation, error) {
	result := Installation{Digest: bundle.digest}
	if ctx == nil || root == nil || !hashPattern.MatchString(bundle.digest) || len(bundle.files) < 3 {
		return result, errors.New("invalid host installation request")
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !hostfs.RootOwnedByCurrentUser(root) {
		return result, errors.New("unsafe host installation directory")
	}
	if _, err := root.Lstat("bin"); !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("host installation already exists or cannot be inspected")
	}
	if err := installationBoundary(ctx, boundary, "before-create"); err != nil {
		return result, err
	}
	directory := ".release-" + bundle.digest
	if err := root.Mkdir(directory, 0700); err != nil {
		return result, errors.New("host installation staging unavailable; investigate before retry")
	}
	result.Directory = directory
	if err := syncDirectory(root); err != nil {
		return result, err
	}
	staging, err := root.OpenRoot(directory)
	if err != nil {
		return result, errors.New("host installation staging unavailable")
	}
	defer func() { _ = staging.Close() }()
	for _, name := range bundle.names() {
		if err := installationBoundary(ctx, boundary, "before-payload"); err != nil {
			return result, err
		}
		if strings.HasPrefix(name, "scripts/") {
			if err := staging.Mkdir("scripts", 0700); err != nil && !errors.Is(err, fs.ErrExist) {
				return result, errors.New("host catalog directory creation failed")
			}
		}
		if err := writeExclusive(staging, name, bundle.files[name], fs.FileMode(bundle.modes[name])); err != nil {
			return result, err
		}
	}
	metadata := []struct {
		name string
		data []byte
	}{
		{"release-manifest.json", bundle.manifest}, {"release-manifest.sig", bundle.signature}, {"release-key.pem", bundle.publicKey},
	}
	for _, file := range metadata {
		if err := writeExclusive(staging, file.name, file.data, 0640); err != nil {
			return result, err
		}
	}
	receipt, err := json.Marshal(struct{ Schema, Digest string }{"HostInstallationV1", bundle.digest})
	if err != nil {
		return result, errors.New("host installation receipt encoding failed")
	}
	if err := writeExclusive(staging, "INSTALLATION.json", receipt, 0640); err != nil {
		return result, err
	}
	if scripts, err := staging.OpenRoot("scripts"); err == nil {
		syncErr := syncDirectory(scripts)
		closeErr := scripts.Close()
		if syncErr != nil || closeErr != nil {
			return result, errors.New("host catalog sync failed")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("host catalog inspection failed")
	}
	if err := syncDirectory(staging); err != nil {
		return result, err
	}
	if err := installationBoundary(ctx, boundary, "before-activation"); err != nil {
		return result, err
	}
	// Symlink is create-only. Even a competing installer cannot replace a runner.
	result.ActivationPossible = true
	if err := root.Symlink(directory, "bin"); err != nil {
		return result, errors.New("host activation failed; investigate bin identity")
	}
	if err := installationBoundary(ctx, boundary, "after-activation"); err != nil {
		return result, err
	}
	if err := syncDirectory(root); err != nil {
		return result, err
	}
	target, err := root.Readlink("bin")
	if err != nil || target != directory {
		return result, errors.New("host activation identity could not be verified")
	}
	verified, err := Inspect(ctx, root, bundle.publicKey)
	if err != nil || verified.Digest() != bundle.Digest() {
		return result, errors.New("installed host release verification failed")
	}
	result.Activated = true
	return result, nil
}
func installationBoundary(ctx context.Context, boundary func(string) error, name string) error {
	if ctx.Err() != nil {
		return errors.New("host installation interrupted; inspect retained state")
	}
	if boundary != nil {
		if err := boundary(name); err != nil {
			return errors.New("host installation interrupted; inspect retained state")
		}
	}
	return nil
}
func writeExclusive(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return errors.New("host installation file creation failed")
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(mode); err != nil {
		return errors.New("host installation file permissions failed")
	}
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return errors.New("host installation file write failed")
	}
	if err := file.Sync(); err != nil {
		return errors.New("host installation file sync failed")
	}
	if err := file.Close(); err != nil {
		return errors.New("host installation file close failed")
	}
	return nil
}
func syncDirectory(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return errors.New("host installation directory unavailable")
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return errors.New("host installation directory sync failed; investigate durability")
	}
	return nil
}
