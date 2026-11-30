// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

// Package hostfs reads file ownership from an already opened descriptor.
package hostfs

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Owner returns the observed UID/GID without changing the file. The descriptor
// must remain open for this call. No paths, process execution or raw syscalls.
func Owner(file *os.File) (uint32, uint32, error) {
	if file == nil {
		return 0, 0, errors.New("file ownership unavailable")
	}
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil {
		return 0, 0, errors.New("file ownership unavailable")
	}
	return stat.Uid, stat.Gid, nil
}

// Devices observes the filesystem device and, for a device node, its raw device
// number. Interpretation of these opaque numbers is platform-specific.
func Devices(file *os.File) (uint64, uint64, error) {
	if file == nil {
		return 0, 0, errors.New("file device identity unavailable")
	}
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil {
		return 0, 0, errors.New("file device identity unavailable")
	}
	return uint64(stat.Dev), uint64(stat.Rdev), nil
}

// Space observes the filesystem holding an open descriptor, in blocks: total,
// free, and available to an unprivileged writer. Block size is omitted; only
// ratios are meaningful to callers.
func Space(file *os.File) (total, free, available uint64, err error) {
	if file == nil {
		return 0, 0, 0, errors.New("filesystem space unavailable")
	}
	var stat unix.Statfs_t
	if unix.Fstatfs(int(file.Fd()), &stat) != nil {
		return 0, 0, 0, errors.New("filesystem space unavailable")
	}
	return uint64(stat.Blocks), uint64(stat.Bfree), uint64(stat.Bavail), nil
}

// Status is one descriptor observation. Comparing two observations detects
// replacement or modification during a read; it is not a filesystem lock.
type Status struct {
	Device, Inode, Links uint64
	Mode, UID, GID       uint32
	Size                 int64
	ModifiedNanoseconds  int64
	ChangedNanoseconds   int64
}

// Observe reads the descriptor's identity, owner, link count, size and times
// without changing the file. Interpretation of device numbers is platform-specific.
func Observe(file *os.File) (Status, error) {
	if file == nil {
		return Status{}, errors.New("file status unavailable")
	}
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil {
		return Status{}, errors.New("file status unavailable")
	}
	return Status{Device: uint64(stat.Dev), Inode: uint64(stat.Ino), Links: uint64(stat.Nlink), Mode: uint32(stat.Mode), UID: stat.Uid, GID: stat.Gid, Size: stat.Size, ModifiedNanoseconds: stat.Mtim.Nano(), ChangedNanoseconds: stat.Ctim.Nano()}, nil
}
