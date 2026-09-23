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

func networkDeleteIDFixture() sdkNetworkDeleteIDTarget {
	return sdkNetworkDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project",
		NetworkID: "2001", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericNetworkDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := networkDeleteIDFixture()
	if !good.valid() {
		t.Fatal("original numeric selector rejected")
	}
	for _, change := range []func(*sdkNetworkDeleteIDTarget){
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "ctrldb-example-network" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "0" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "02001" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "18446744073709551616" },
		func(v *sdkNetworkDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkNetworkDeleteIDTarget) { v.Account = "" },
		func(v *sdkNetworkDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe network deletion selector accepted")
		}
	}
}

func TestNumericNetworkDeleteTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := networkDeleteIDFixture()
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"2001\",\"operationType\":\"delete\"}'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	raw, err := boundary.deleteProvisionedNetworkByID(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","targetId":"2001","operationType":"delete"}` {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := networkDeleteIDProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("deletion program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.deleteProvisionedNetworkByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled deletion dispatched")
	}
	bad := target
	bad.NetworkID = "ctrldb-example-network"
	if _, err := boundary.deleteProvisionedNetworkByID(context.Background(), runtime, bad); err == nil {
		t.Fatal("name-based deletion dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected deletion reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf sensitive-provider-text >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.deleteProvisionedNetworkByID(context.Background(), runtime, target)
	if err != errNetworkDeleteID || len(partial) != 0 {
		t.Fatal("ambiguous deletion failure not sanitized")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("deletion silently retried")
	}
	script = "#!/bin/sh\nprintf y >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"2001\",\"operationType\":\"delete\"}'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err = boundary.deleteProvisionedNetworkByID(context.Background(), runtime, target)
	if err != errNetworkDeleteID || string(partial) != `{"id":"3001","targetId":"2001","operationType":"delete"}` {
		t.Fatal("original operation lost after ambiguous process outcome")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"xy" {
		t.Fatal("ambiguous deletion silently retried")
	}
}
