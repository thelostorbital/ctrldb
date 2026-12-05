// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"bytes"
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Refuse inherited overrides, dependency directories, enablement links and
// aliases before creating a new unit. No absence observation is deletion custody.
// Bounds keep discovery finite even on an unexpected host filesystem.
func verifyUnitFiles(ctx context.Context, paths, names []string) error {
	return verifyUnitFilesAllowing(ctx, paths, names, nil)
}

func verifyUnitFilesAllowing(ctx context.Context, paths, names []string, installed map[string][]byte) error {
	return verifyUnitFilesWithBootLink(ctx, paths, names, installed, nil)
}

func verifyUnitFilesWithBootLink(ctx context.Context, paths, names []string, installed map[string][]byte, link *UnitFileChange) error {
	if link != nil && verifyBootLink(*link) != nil {
		return errManager
	}
	candidates := []string{"service.d"}
	for _, name := range names {
		candidates = append(candidates, name, name+".d", name+".wants", name+".requires", name+".upholds")
		stem := strings.TrimSuffix(name, ".service")
		for i, b := range stem {
			if b == '-' {
				candidates = append(candidates, stem[:i+1]+".service.d")
			}
		}
	}
	slices.Sort(candidates)
	candidates = slices.Compact(candidates)
	for _, directory := range paths {
		if ctx.Err() != nil {
			return errManager
		}
		root, err := os.OpenRoot(directory)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errManager
		}
		err = inspectUnitRoot(ctx, root, directory, names, candidates, installed, link)
		closeErr := root.Close()
		if err != nil || closeErr != nil {
			return errManager
		}
	}
	return nil
}
func inspectUnitRoot(ctx context.Context, root *os.Root, directory string, names, candidates []string, installed map[string][]byte, link *UnitFileChange) error {
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !hostfs.RootOwnedByCurrentUser(root) {
		return errManager
	}
	for _, name := range candidates {
		if ctx.Err() != nil {
			return errManager
		}
		if expected, ok := installed[filepath.Join(directory, name)]; ok {
			if verifyUnitBytes(root, name, expected) != nil {
				return errManager
			}
			continue
		}
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errManager
		}
	}
	dir, err := root.Open(".")
	if err != nil {
		return errManager
	}
	entries, readErr := dir.ReadDir(4097)
	closeErr := dir.Close()
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || closeErr != nil || len(entries) > 4096 {
		return errManager
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return errManager
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := root.Readlink(name)
			if err != nil {
				return errManager
			}
			if slices.Contains(names, filepath.Base(target)) {
				return errManager
			}
		}
		if strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds") {
			for _, unit := range names {
				if link != nil && filepath.Join(directory, name, unit) == link.Path {
					if verifyBootLink(*link) != nil {
						return errManager
					}
					continue
				}
				if _, err := root.Lstat(filepath.Join(name, unit)); !errors.Is(err, os.ErrNotExist) {
					return errManager
				}
			}
		}
	}
	return nil
}

func verifyUnitBytes(root *os.Root, name string, expected []byte) error {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() != int64(len(expected)) {
		return errManager
	}
	file, err := root.Open(name)
	if err != nil {
		return errManager
	}
	opened, statErr := file.Stat()
	owned := hostfs.OwnedByCurrentUser(file)
	data, readErr := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	owned = owned && hostfs.OwnedByCurrentUser(file)
	closeErr := file.Close()
	if !owned || statErr != nil || readErr != nil || closeErr != nil || !os.SameFile(info, opened) || !bytes.Equal(data, expected) {
		return errManager
	}
	return nil
}
