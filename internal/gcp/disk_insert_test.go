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
	"time"
)

func diskInsertTargetFixture(t *testing.T) sdkDiskInsertTarget {
	r, _, _ := provisionedDiskFixture(t)
	return sdkDiskInsertTarget{Account: "operator@example.invalid", Project: r.Project, Zone: r.Zone, RequestID: "11111111-2222-4333-8444-555555555555", Body: r.Body}
}
func TestDiskInsertTargetRefusesExpandedBody(t *testing.T) {
	good := diskInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, fault := range []string{"account", "project", "zone", "request", "size", "source", "field", "duplicate", "null", "label"} {
		v := good
		switch fault {
		case "account":
			v.Account = ""
		case "project":
			v.Project = "foreign-project"
		case "zone":
			v.Zone = "us-east1-b"
		case "request":
			v.RequestID = "00000000-0000-0000-0000-000000000000"
		case "size":
			v.Body = []byte(strings.Replace(string(v.Body), `"sizeGb":"20"`, `"sizeGb":"0"`, 1))
		case "source":
			v.Body = []byte(strings.Replace(string(v.Body), "/global/images/", "/global/snapshots/", 1))
		case "field":
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"resourcePolicies":["foreign"],"name":`, 1))
		case "duplicate":
			v.Body = []byte(strings.Replace(string(v.Body), `"sizeGb":"20"`, `"sizeGb":"20","sizeGb":"20"`, 1))
		case "null":
			v.Body = []byte(`null`)
		case "label":
			v.Body = []byte(strings.Replace(string(v.Body), `"ctrldb":"example"`, `"ctrldb":"invalid value"`, 1))
		}
		if v.valid() {
			t.Fatal("unsafe target accepted", fault)
		}
	}
}
func TestDiskInsertBridgePinsProgramAndNeverRetries(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := diskInsertTargetFixture(t)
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
	raw, err := boundary.insertProvisionedDisk(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"id":"3001","status":"RUNNING"}` {
		t.Fatal("original operation not returned", err)
	}
	encoded, _ := json.Marshal(target)
	expected := diskInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != expected {
		t.Fatal("program or target not fixed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedDisk(ctx, runtime, target); err == nil {
		t.Fatal("canceled insert dispatched")
	}
	bad := target
	bad.RequestID = "invalid"
	if _, err := boundary.insertProvisionedDisk(context.Background(), runtime, bad); err == nil {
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
	if _, err := boundary.insertProvisionedDisk(context.Background(), runtime, target); err == nil {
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
	if _, err := boundary.insertProvisionedDisk(context.Background(), runtime, target); err != errDiskInsert {
		t.Fatal("failure not sanitized", err)
	}
	actual, _ = os.ReadFile(calls)
	if string(actual) != expected+"x" {
		t.Fatal("insert retried")
	}
}

// Once dispatch has happened, even an incomplete original operation response
// must survive a later process error. It is evidence, never proof of success.
func TestDiskInsertRetainsAmbiguousOriginalResponse(t *testing.T) {
	for _, mode := range []string{"stderr", "stderr overflow", "nonzero", "cancel", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			boundary := mustProcessBoundary(t, helperExecutable(t))
			dir := t.TempDir()
			python := filepath.Join(dir, "python")
			marker := filepath.Join(dir, "dispatched")
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			original := `{"id":"3001","name":"operation-example"}`
			program := "#!/bin/sh\nprintf '%s' '" + original + "'\nprintf x >> " + quote(marker) + "\n"
			switch mode {
			case "stderr":
				program += "printf 'SYNTHETIC_SECRET' >&2\n"
			case "stderr overflow":
				program += "head -c 1025 /dev/zero >&2\n"
			case "nonzero":
				program += "exit 23\n"
			case "cancel":
				program += "while :; do sleep 1; done\n"
			case "overflow":
				program += "head -c 131073 /dev/zero\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(python)
			if err != nil {
				t.Fatal(err)
			}
			runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type outcome struct {
				raw []byte
				err error
			}
			done := make(chan outcome, 1)
			target := diskInsertTargetFixture(t)
			go func() { raw, err := boundary.insertProvisionedDisk(ctx, runtime, target); done <- outcome{raw, err} }()
			if mode == "cancel" {
				deadline := time.Now().Add(5 * time.Second)
				for {
					calls, err := os.ReadFile(marker)
					if err == nil && string(calls) == "x" {
						break
					}
					if err == nil && len(calls) > 1 {
						t.Fatal("insert retried before cancellation")
					}
					if err != nil && !os.IsNotExist(err) {
						t.Fatal("cannot observe insert dispatch", err)
					}
					if time.Now().After(deadline) {
						t.Fatal("insert did not dispatch")
					}
					time.Sleep(5 * time.Millisecond)
				}
				cancel()
			}
			var got outcome
			select {
			case got = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("transport did not finish")
			}
			if got.err != errDiskInsert {
				t.Fatal("ambiguous insert accepted", got.err)
			}
			if mode == "overflow" {
				if len(got.raw) != 0 {
					t.Fatal("truncated output retained as original")
				}
			} else if string(got.raw) != original {
				t.Fatal("original evidence lost", string(got.raw))
			}
			calls, err := os.ReadFile(marker)
			if err != nil || string(calls) != "x" {
				t.Fatal("insert retried", err)
			}
			if strings.Contains(got.err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("stderr leaked")
			}
		})
	}
}
