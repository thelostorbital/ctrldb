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

func instanceDeleteIDFixture() sdkInstanceDeleteIDTarget {
	return sdkInstanceDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		InstanceID: "4001", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericInstanceDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := instanceDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric VM selector rejected")
	}
	for _, change := range []func(*sdkInstanceDeleteIDTarget){
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "ctrldb-example-vm" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "0" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "04001" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "18446744073709551616" },
		func(v *sdkInstanceDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkInstanceDeleteIDTarget) { v.Zone = "../foreign" },
		func(v *sdkInstanceDeleteIDTarget) { v.Account = "" },
		func(v *sdkInstanceDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe VM deletion selector accepted")
		}
	}
}

func TestNumericInstanceDeleteTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := instanceDeleteIDFixture()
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
	raw, err := boundary.deleteProvisionedInstanceByID(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := instanceDeleteIDProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("VM deletion program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.deleteProvisionedInstanceByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled VM deletion dispatched")
	}
	bad := target
	bad.InstanceID = "ctrldb-example-vm"
	if _, err := boundary.deleteProvisionedInstanceByID(context.Background(), runtime, bad); err == nil {
		t.Fatal("name-based VM deletion dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected VM deletion reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"delete\"}'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.deleteProvisionedInstanceByID(context.Background(), runtime, target)
	if err != errInstanceDeleteID || string(partial) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("ambiguous original operation lost", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous VM deletion silently retried")
	}
}
