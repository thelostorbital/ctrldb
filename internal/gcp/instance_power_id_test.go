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

func instancePowerIDFixture(action string) sdkInstancePowerIDTarget {
	return sdkInstancePowerIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		InstanceID: "4001", RequestID: "11111111-2222-4333-8444-555555555555", Action: action,
	}
}

func TestNumericInstancePowerRejectsNamesUnboundSelectorsAndOtherActions(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		if !instancePowerIDFixture(action).valid() {
			t.Fatal("numeric VM power selector rejected:", action)
		}
	}
	good := instancePowerIDFixture("stop")
	for _, change := range []func(*sdkInstancePowerIDTarget){
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "ctrldb-example-vm" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "0" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "04001" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "18446744073709551616" },
		func(v *sdkInstancePowerIDTarget) { v.Project = "../foreign" },
		func(v *sdkInstancePowerIDTarget) { v.Zone = "../foreign" },
		func(v *sdkInstancePowerIDTarget) { v.Account = "" },
		func(v *sdkInstancePowerIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "delete" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "reset" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "suspend" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "Stop" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe VM power selector accepted", bad)
		}
	}
}

func TestNumericInstancePowerTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	response := `{"id":"3001","targetId":"4001","operationType":"stop"}`
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	target := instancePowerIDFixture("stop")
	raw, err := boundary.changeOriginalInstancePowerByID(context.Background(), runtime, target)
	if err != nil || string(raw) != response {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := instancePowerIDProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("VM power program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.changeOriginalInstancePowerByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled VM power change dispatched")
	}
	for _, bad := range []sdkInstancePowerIDTarget{
		func() sdkInstancePowerIDTarget { v := target; v.InstanceID = "ctrldb-example-vm"; return v }(),
		func() sdkInstancePowerIDTarget { v := target; v.Action = "delete"; return v }(),
	} {
		if _, err := boundary.changeOriginalInstancePowerByID(context.Background(), runtime, bad); err == nil {
			t.Fatal("unsafe VM power change dispatched", bad)
		}
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected VM power change reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '" + response + "'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.changeOriginalInstancePowerByID(context.Background(), runtime, target)
	if err != errInstancePowerID || string(partial) != response {
		t.Fatal("ambiguous original operation lost", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous VM power change silently retried")
	}
}
