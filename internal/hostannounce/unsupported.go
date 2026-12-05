// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostannounce

import "io"

// Run refuses: the first-boot announcement exists only on the Linux VM.
func Run(_ []string, diagnostics io.Writer) int {
	_, _ = io.WriteString(diagnostics, errAnnouncement.Error()+"\n")
	return 1
}
