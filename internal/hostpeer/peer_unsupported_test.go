// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostpeer

import "testing"

func TestUnsupportedPlatformRefusesPeerProof(t *testing.T) {
	if _, err := Read(nil); err == nil {
		t.Fatal("unsupported credentials accepted")
	}
}
