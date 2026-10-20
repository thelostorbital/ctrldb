// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"errors"
	"io"
	"io/fs"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

const maintenanceDirectory = "maintenance"

// A completed operation is recognized only with the authorization digest the
// caller has independently verified. Without it, only an absent/empty journal
// and absent resume directory are clear. The automation gate must be held
// between this observation and any effect; all writers hold the same gate.
func noMaintenanceFence(root *os.Root, authorizationSHA ...string) bool {
	if root == nil || verifyVisibleBootRoot(root) != nil {
		return false
	}
	if _, err := root.Lstat(maintenanceResumeDirectory); !errors.Is(err, fs.ErrNotExist) {
		return err == nil && len(authorizationSHA) == 1 && completedMaintenanceFence(root, authorizationSHA[0])
	}
	dir, err := openMaintenanceDirectory(root)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.Open(".")
	if err != nil {
		return false
	}
	entries, readErr := file.ReadDir(1)
	closeErr := file.Close()
	before, beforeErr := dir.Stat(".")
	after, afterErr := root.Lstat(maintenanceDirectory)
	return (readErr == nil || errors.Is(readErr, io.EOF)) && closeErr == nil && len(entries) == 0 && beforeErr == nil && afterErr == nil && os.SameFile(before, after) && before.Mode() == after.Mode() && verifyVisibleBootRoot(root) == nil
}

func openMaintenanceDirectory(root *os.Root) (*os.Root, error) {
	if root == nil {
		return nil, errActivation
	}
	info, err := root.Lstat(maintenanceDirectory)
	if err != nil {
		return nil, err
	}
	if info.Mode() != os.ModeDir|0700 {
		return nil, errActivation
	}
	dir, err := root.OpenRoot(maintenanceDirectory)
	if err != nil {
		return nil, errActivation
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hostfs.RootOwnedByCurrentUser(dir) {
		_ = dir.Close()
		return nil, errActivation
	}
	return dir, nil
}
