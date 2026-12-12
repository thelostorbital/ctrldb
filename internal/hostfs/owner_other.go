// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package hostfs

import (
	"errors"
	"os"
)

func Owner(*os.File) (uint32, uint32, error) {
	return 0, 0, errors.New("file ownership unavailable on unsupported platform")
}

func Devices(*os.File) (uint64, uint64, error) {
	return 0, 0, errors.New("file device identity unavailable on unsupported platform")
}

func Space(*os.File) (uint64, uint64, uint64, error) {
	return 0, 0, 0, errors.New("filesystem space unavailable on unsupported platform")
}

// Status mirrors the supported-platform observation; it is never populated here.
type Status struct {
	Device, Inode, Links uint64
	Mode, UID, GID       uint32
	Size                 int64
	ModifiedNanoseconds  int64
	ChangedNanoseconds   int64
}

func Observe(*os.File) (Status, error) {
	return Status{}, errors.New("file status unavailable on unsupported platform")
}
