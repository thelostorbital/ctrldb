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
