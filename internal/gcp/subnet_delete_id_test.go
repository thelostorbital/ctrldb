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

func subnetDeleteIDFixture() sdkSubnetDeleteIDTarget {
	return sdkSubnetDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Region: "us-central1",
		SubnetID: "4001", SubnetName: "ctrldb-example-subnet", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericSubnetDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := subnetDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric subnet selector rejected")
	}
	for _, change := range []func(*sdkSubnetDeleteIDTarget){
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "ctrldb-example-subnet" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "0" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "04001" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "18446744073709551616" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetName = "" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetName = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Region = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Account = "" },
		func(v *sdkSubnetDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe subnet deletion selector accepted")
		}
	}
}

func TestNumericSubnetDeleteTransportIsSingleDispatch(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := subnetDeleteIDFixture()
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
	raw, err := boundary.deleteProvisionedSubnetByID(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("original operation lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := subnetDeleteIDProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("subnet deletion program or numeric target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.deleteProvisionedSubnetByID(ctx, runtime, target); err == nil {
		t.Fatal("canceled subnet deletion dispatched")
	}
	bad := target
	bad.SubnetID = target.SubnetName
	if _, err := boundary.deleteProvisionedSubnetByID(context.Background(), runtime, bad); err == nil {
		t.Fatal("name-based subnet deletion dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected subnet deletion reached process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"targetId\":\"4001\",\"operationType\":\"delete\"}'\nprintf provider-warning >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.deleteProvisionedSubnetByID(context.Background(), runtime, target)
	if err != errSubnetDeleteID || string(partial) != `{"id":"3001","targetId":"4001","operationType":"delete"}` {
		t.Fatal("ambiguous original operation lost", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous subnet deletion silently retried")
	}
}
