// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func instanceInsertTargetFixture(t *testing.T) sdkInstanceInsertTarget {
	t.Helper()
	plan, _, _ := plannedCostFixture(t)
	var wire struct {
		InstanceRequest *provision.InstanceCreationRequest `json:"instanceRequest"`
	}
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.InstanceRequest == nil {
		t.Fatal("reviewed VM request unavailable")
	}
	r := wire.InstanceRequest
	return sdkInstanceInsertTarget{Account: "operator@example.invalid", Project: r.Project, Zone: r.Zone,
		RequestID: "11111111-2222-4333-8444-555555555555", Body: r.Body}
}

func TestInstanceInsertTargetRefusesUnsafeBody(t *testing.T) {
	good := instanceInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("reviewed private VM body rejected")
	}
	for name, change := range map[string]func(*sdkInstanceInsertTarget){
		"account": func(v *sdkInstanceInsertTarget) { v.Account = "" },
		"project": func(v *sdkInstanceInsertTarget) { v.Project = "foreign-project" },
		"zone":    func(v *sdkInstanceInsertTarget) { v.Zone = "us-east1-b" },
		"request": func(v *sdkInstanceInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		"public ip": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"accessConfigs":[]`), []byte(`"accessConfigs":[{"type":"ONE_TO_ONE_NAT"}]`), 1)
		},
		"unprotected": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"deletionProtection":true`), []byte(`"deletionProtection":false`), 1)
		},
		"unknown field": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"name":`), []byte(`"credentials":"SYNTHETIC_SECRET","name":`), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			if bad.valid() {
				t.Fatal("unsafe instance request accepted")
			}
		})
	}
}

func TestInstanceInsertBridgeSingleDispatchAndAmbiguousResponse(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := instanceInsertTargetFixture(t)
	dir := t.TempDir()
	python, calls := filepath.Join(dir, "python"), filepath.Join(dir, "calls")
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
	raw, err := boundary.insertProvisionedInstance(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","status":"RUNNING"}` {
		t.Fatal("original VM operation missing", err)
	}
	encoded, _ := json.Marshal(target)
	expected := instanceInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("VM insert program or target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedInstance(ctx, runtime, target); err == nil {
		t.Fatal("canceled VM insert dispatched")
	}
	bad := target
	bad.RequestID = "invalid"
	if _, err := boundary.insertProvisionedInstance(context.Background(), runtime, bad); err == nil {
		t.Fatal("invalid VM insert dispatched")
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected {
		t.Fatal("rejected VM request reached provider process")
	}
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"id\":\"3001\",\"status\":\"RUNNING\"}'\nprintf synthetic-failure >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	partial, err := boundary.insertProvisionedInstance(context.Background(), runtime, target)
	if err != errInstanceInsert || string(partial) != `{"id":"3001","status":"RUNNING"}` {
		t.Fatal("ambiguous original operation lost or promoted", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("ambiguous VM insert was retried")
	}
}

func TestInstanceInsertNumericAttachmentsAreCompleteAndDistinct(t *testing.T) {
	good := instanceInsertTargetFixture(t)
	good.NetworkID, good.SubnetID, good.BootDiskID, good.DataDiskID = "1001", "2001", "7101", "7102"
	if !good.valid() {
		t.Fatal("original numeric attachment set rejected")
	}
	for _, change := range []func(*sdkInstanceInsertTarget){
		func(v *sdkInstanceInsertTarget) { v.NetworkID = "" }, func(v *sdkInstanceInsertTarget) { v.SubnetID = "named-subnet" }, func(v *sdkInstanceInsertTarget) { v.BootDiskID = "07101" }, func(v *sdkInstanceInsertTarget) { v.DataDiskID = v.BootDiskID },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("partial or ambiguous attachment accepted")
		}
	}
}
