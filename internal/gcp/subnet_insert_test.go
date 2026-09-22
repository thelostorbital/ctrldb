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

func subnetInsertTargetFixture(t *testing.T) sdkSubnetInsertTarget {
	t.Helper()
	return sdkSubnetInsertTarget{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", NetworkID: "2001", RequestID: "11111111-2222-4333-8444-555555555555", Body: []byte(`{"name":"ctrldb-example-subnet","network":"projects/example-project/global/networks/ctrldb-example-network","ipCidrRange":"10.40.0.0/24","privateIpGoogleAccess":true,"purpose":"PRIVATE","stackType":"IPV4_ONLY","enableFlowLogs":false}`)}
}
func TestSubnetInsertTargetRefusesExpandedBody(t *testing.T) {
	good := subnetInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, bad := range []string{
		`null`,
		strings.Replace(string(good.Body), `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`, 1),
		strings.Replace(string(good.Body), `"PRIVATE"`, `"REGIONAL_MANAGED_PROXY"`, 1),
		strings.Replace(string(good.Body), `"IPV4_ONLY"`, `"IPV4_IPV6"`, 1),
		strings.Replace(string(good.Body), `"enableFlowLogs":false`, `"enableFlowLogs":true`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"192.168.0.0/15"`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"10.40.0.1/24"`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"0.0.0.0/0"`, 1),
		strings.Replace(string(good.Body), `projects/example-project/`, `projects/foreign-project/`, 1),
		strings.Replace(string(good.Body), `ctrldb-example-network`, `2999`, 1),
		strings.Replace(string(good.Body), `"name":`, `"secondaryIpRanges":[],"name":`, 1),
		strings.Replace(string(good.Body), `"enableFlowLogs":false`, `"enableFlowLogs":false,"enableFlowLogs":false`, 1),
		strings.Replace(string(good.Body), `,"enableFlowLogs":false`, ``, 1),
		strings.Replace(string(good.Body), `"name":`, `"Name":`, 1),
	} {
		v := good
		v.Body = []byte(bad)
		if v.valid() {
			t.Fatal("expanded request accepted", bad)
		}
	}
	for _, change := range []func(*sdkSubnetInsertTarget){func(v *sdkSubnetInsertTarget) { v.NetworkID = "ctrldb-example-network" }, func(v *sdkSubnetInsertTarget) { v.NetworkID = "0" }, func(v *sdkSubnetInsertTarget) { v.Region = "" }, func(v *sdkSubnetInsertTarget) { v.Account = "" }, func(v *sdkSubnetInsertTarget) { v.Project = "../foreign" }, func(v *sdkSubnetInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" }} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("invalid target accepted")
		}
	}
}
func TestSubnetInsertBridgePinsProgramAndNeverRetries(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := subnetInsertTargetFixture(t)
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"status\":\"RUNNING\"}'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	raw, err := boundary.insertProvisionedSubnet(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","status":"RUNNING"}` {
		t.Fatal("original operation not returned", err)
	}
	encoded, _ := json.Marshal(target)
	expected := subnetInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("program or target not fixed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedSubnet(ctx, runtime, target); err == nil {
		t.Fatal("canceled insert dispatched")
	}
	bad := target
	bad.RequestID = "invalid"
	if _, err := boundary.insertProvisionedSubnet(context.Background(), runtime, bad); err == nil {
		t.Fatal("invalid insert dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected insert dispatched")
	}
	replacement := python + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, python); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.insertProvisionedSubnet(context.Background(), runtime, target); err == nil {
		t.Fatal("replacement interpreter accepted")
	}
	info, err = os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime.pythonInfo = info
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf sensitive-provider-text >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.insertProvisionedSubnet(context.Background(), runtime, target); err != errSubnetInsert {
		t.Fatal("failure not sanitized", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("insert retried")
	}
}
