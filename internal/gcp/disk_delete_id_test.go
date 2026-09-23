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

func diskDeleteIDFixture() sdkDiskDeleteIDTarget {
	return sdkDiskDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		DiskID: "4001", DiskName: "ctrldb-example-disk", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericDiskDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := diskDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric disk selector rejected")
	}
	for _, change := range []func(*sdkDiskDeleteIDTarget){
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "ctrldb-example-disk" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "0" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "04001" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "18446744073709551616" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskName = "" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskName = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Zone = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Account = "" },
		func(v *sdkDiskDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe disk deletion selector accepted")
		}
	}
}

func TestNumericDiskDeleteTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := diskDeleteIDFixture()
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"delete\"}'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	raw, err := boundary.deleteProvisionedDiskByID(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := diskDeleteIDProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("disk deletion program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.deleteProvisionedDiskByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled disk deletion dispatched")
	}
	bad := target
	bad.DiskID = target.DiskName
	if _, err := boundary.deleteProvisionedDiskByID(context.Background(), runtime, bad); err == nil {
		t.Fatal("name-based disk deletion dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected disk deletion reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"delete\"}'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.deleteProvisionedDiskByID(context.Background(), runtime, target)
	if err != errDiskDeleteID || string(partial) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("ambiguous original operation lost", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous disk deletion silently retried")
	}
}
