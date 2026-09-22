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

func networkInsertTargetFixture(t *testing.T) sdkNetworkInsertTarget {
	t.Helper()
	return sdkNetworkInsertTarget{Account: "operator@example.invalid", Project: "example-project", RequestID: "11111111-2222-4333-8444-555555555555", Body: []byte(`{"name":"ctrldb-example-network","autoCreateSubnetworks":false,"routingConfig":{"routingMode":"REGIONAL"},"mtu":1460}`)}
}
func TestNetworkInsertTargetRefusesExpandedBody(t *testing.T) {
	good := networkInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, bad := range []string{
		`null`,
		strings.Replace(string(good.Body), `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":true`, 1),
		strings.Replace(string(good.Body), `"REGIONAL"`, `"GLOBAL"`, 1),
		strings.Replace(string(good.Body), `"mtu":1460`, `"mtu":1500`, 1),
		strings.Replace(string(good.Body), `"name":`, `"resourceManagerTags":{},"name":`, 1),
		strings.Replace(string(good.Body), `"mtu":1460`, `"mtu":1460,"mtu":1460`, 1),
		strings.Replace(string(good.Body), `"autoCreateSubnetworks":false,`, ``, 1),
		strings.Replace(string(good.Body), `"name":`, `"Name":`, 1),
	} {
		v := good
		v.Body = []byte(bad)
		if v.valid() {
			t.Fatal("expanded request accepted", bad)
		}
	}
	for _, change := range []func(*sdkNetworkInsertTarget){func(v *sdkNetworkInsertTarget) { v.Account = "" }, func(v *sdkNetworkInsertTarget) { v.Project = "../foreign" }, func(v *sdkNetworkInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" }} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("invalid target accepted")
		}
	}
}
func TestNetworkInsertBridgePinsProgramAndNeverRetries(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := networkInsertTargetFixture(t)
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
	raw, err := boundary.insertProvisionedNetwork(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","status":"RUNNING"}` {
		t.Fatal("original operation not returned", err)
	}
	encoded, _ := json.Marshal(target)
	expected := networkInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("program or target not fixed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedNetwork(ctx, runtime, target); err == nil {
		t.Fatal("canceled insert dispatched")
	}
	bad := target
	bad.RequestID = "invalid"
	if _, err := boundary.insertProvisionedNetwork(context.Background(), runtime, bad); err == nil {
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
	if _, err := boundary.insertProvisionedNetwork(context.Background(), runtime, target); err == nil {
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
	if _, err := boundary.insertProvisionedNetwork(context.Background(), runtime, target); err != errNetworkInsert {
		t.Fatal("failure not sanitized", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("insert retried")
	}
}

func TestNetworkInsertDescriptionIsClosedAndReadBack(t *testing.T) {
	target := networkInsertTargetFixture(t)
	var body provisionedNetworkBody
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("fixture")
	}
	body.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
	target.Body, _ = json.Marshal(body)
	if !target.valid() {
		t.Fatal("review marker refused")
	}
	s, op, raw := submittedNetworkFixture(t)
	s.target = target
	var wire networkSubmissionWire
	if json.Unmarshal([]byte(op), &wire) != nil {
		t.Fatal("fixture")
	}
	var object map[string]any
	if json.Unmarshal([]byte(raw), &object) != nil {
		t.Fatal("fixture")
	}
	for _, description := range []string{"", body.Description, "foreign"} {
		object["description"] = description
		encoded, _ := json.Marshal(object)
		_, err := matchSubmittedNetwork(encoded, s, wire)
		if (err == nil) != (description == body.Description) {
			t.Fatal("description mismatch accepted or exact marker refused", err)
		}
	}
	for _, invalid := range []string{"foreign", body.Description + " extra", "ctrldb-provision/v1 review=" + strings.Repeat("A", 64)} {
		body.Description = invalid
		target.Body, _ = json.Marshal(body)
		if target.valid() {
			t.Fatal("arbitrary description admitted")
		}
	}
}
