// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

// Package hostvolumeprep prepares and grows the data volume on the Linux
// database VM. Other platforms refuse every request.
package hostvolumeprep

import (
	"io"
	"os"
)

// RunVolume refuses: volume preparation exists only on Linux.
func RunVolume([]string, io.Reader, io.Writer) int {
	_, _ = io.WriteString(os.Stderr, "volume preparation refused or incomplete; preserve intent and investigate\n")
	return 1
}

// RunVolumeGrowth refuses: volume growth exists only on Linux.
func RunVolumeGrowth([]string, io.Reader, io.Writer) int {
	_, _ = io.WriteString(os.Stderr, "volume growth refused or incomplete; preserve intent and investigate\n")
	return 1
}
