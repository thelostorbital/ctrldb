// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestRunnerRefusesUnstampedBuildBeforeHostAccess(t *testing.T) {
	var diagnostics bytes.Buffer
	code := run(context.Background(), []string{"initialize", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, &diagnostics)
	if code == 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
		t.Fatal("unstamped runner accepted", code, diagnostics.String())
	}
}
func TestRunnerRejectsAmbiguousArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"shell"}, {"initialize"}, {"initialize", "--stack", "/tmp/ctrldb"}, {"initialize", "--stack", "/opt/ctrldb", "--session-key-sha256", "bad"}, {"initialize", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("A", 64)}} {
		var diagnostics bytes.Buffer
		if run(context.Background(), args, &diagnostics) == 0 {
			t.Fatal("invalid arguments accepted")
		}
	}
}
func TestPrivateRunnerInputsRejectLinksModesAndBounds(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("valid", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("public-key-fixture")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := readPrivateInput(root, "valid", 32); err != nil || string(data) != "public-key-fixture" {
		t.Fatal("valid bounded input rejected", err)
	}
	if _, err := readPrivateInput(root, "valid", 4); err == nil {
		t.Fatal("oversized input admitted")
	}
	if err := root.Symlink("valid", "link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateInput(root, "link", 32); err == nil {
		t.Fatal("symbolic link admitted")
	}
	if err := root.Chmod("valid", 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateInput(root, "valid", 32); err == nil {
		t.Fatal("shared input admitted")
	}
}
