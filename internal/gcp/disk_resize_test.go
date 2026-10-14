// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func diskResizeFixture() sdkDiskResizeTarget {
	return sdkDiskResizeTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		OldSizeGiB: 100, NewSizeGiB: 200, DiskID: "4001", DiskName: "ctrldb-example-disk", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericDiskResizeRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := diskResizeFixture()
	if !good.valid() {
		t.Fatal("numeric disk selector rejected")
	}
	for _, change := range []func(*sdkDiskResizeTarget){
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = v.OldSizeGiB },
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = v.OldSizeGiB - 1 },
		func(v *sdkDiskResizeTarget) { v.OldSizeGiB = 0 },
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = 65537 },
		func(v *sdkDiskResizeTarget) { v.DiskID = "ctrldb-example-disk" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "0" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "04001" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "18446744073709551616" },
		func(v *sdkDiskResizeTarget) { v.DiskName = "" },
		func(v *sdkDiskResizeTarget) { v.DiskName = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Project = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Zone = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Account = "" },
		func(v *sdkDiskResizeTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe disk resize selector accepted")
		}
	}
}

func TestNumericDiskResizeTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := diskResizeFixture()
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"resize\"}'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	raw, err := boundary.resizeDiskByID(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","targetId":"4001","operationType":"resize"}` {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := diskResizeProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("disk resize program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.resizeDiskByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled disk resize dispatched")
	}
	bad := target
	bad.DiskID = target.DiskName
	if _, err := boundary.resizeDiskByID(context.Background(), runtime, bad); err == nil {
		t.Fatal("name-based disk resize dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected disk resize reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"resize\"}'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.resizeDiskByID(context.Background(), runtime, target)
	if err != errDiskResize || string(partial) != `{"id":"3001","targetId":"4001","operationType":"resize"}` {
		t.Fatal("ambiguous original operation lost", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous disk resize silently retried")
	}
}
