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

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func controlBucketInsertTargetFixture(t *testing.T) sdkControlBucketInsertTarget {
	t.Helper()
	_, _, a, _, _ := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.ControlBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	return sdkControlBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: request.Body}
}
func TestControlBucketInsertRejectsExpandedOrUnsafeRequests(t *testing.T) {
	good := controlBucketInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("reviewed request refused")
	}
	for _, fault := range []string{"account", "project", "name", "location", "class", "public", "uniform", "versioning", "soft delete", "review label", "managed label", "extra label", "retention", "unknown", "duplicate", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			v := good
			var b provisionedControlBucketBody
			if json.Unmarshal(v.Body, &b) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "account":
				v.Account = ""
			case "project":
				v.Project = "../foreign"
			case "name":
				b.Name = "../foreign"
			case "location":
				b.Location = "global"
			case "class":
				b.StorageClass = "ARCHIVE"
			case "public":
				b.IAMConfiguration.PublicAccessPrevention = "inherited"
			case "uniform":
				b.IAMConfiguration.UniformBucketLevelAccess.Enabled = false
			case "versioning":
				b.Versioning.Enabled = false
			case "soft delete":
				b.SoftDeletePolicy.RetentionDurationSeconds = "0"
			case "review label":
				b.Labels["ctrldb-review"] = "unrelated"
			case "managed label":
				b.Labels["managed-by"] = "foreign"
			case "extra label":
				b.Labels["extra"] = "unreviewed"
			}
			v.Body, _ = json.Marshal(b)
			switch fault {
			case "retention":
				v.Body = append(v.Body[:len(v.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			case "unknown":
				v.Body = append(v.Body[:len(v.Body)-1], []byte(`,"unexpected":true}`)...)
			case "duplicate":
				v.Body = append([]byte(`{"name":"other",`), v.Body[1:]...)
			case "null":
				v.Body = []byte(`null`)
			case "trailing":
				v.Body = append(v.Body, '\n')
			}
			if v.valid() {
				t.Fatal("unsafe insert accepted")
			}
		})
	}
}

func TestControlBucketInsertPinsProgramAndPreservesAmbiguousResponse(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := controlBucketInsertTargetFixture(t)
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	calls := filepath.Join(dir, "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"generation\":\"1234567890123456\"}'\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	raw, err := boundary.insertProvisionedControlBucket(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"generation":"1234567890123456"}` {
		t.Fatal("response lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := controlBucketInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	got, err := os.ReadFile(calls)
	if err != nil || string(got) != expected {
		t.Fatal("transport altered target/program", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedControlBucket(ctx, runtime, target); err == nil {
		t.Fatal("canceled input dispatched")
	}
	bad := target
	bad.Project = "../foreign"
	if _, err := boundary.insertProvisionedControlBucket(context.Background(), runtime, bad); err == nil {
		t.Fatal("invalid target dispatched")
	}
	replacement := python + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, python); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.insertProvisionedControlBucket(context.Background(), runtime, target); err == nil {
		t.Fatal("replacement interpreter accepted")
	}
	got, _ = os.ReadFile(calls)
	if string(got) != expected {
		t.Fatal("rejected input dispatched")
	}
	info, err = os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime.pythonInfo = info
	script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"generation\":'\nprintf SYNTHETIC_SECRET >&2\nexit 23\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err = boundary.insertProvisionedControlBucket(context.Background(), runtime, target)
	if err != errControlBucketInsert || string(raw) != `{"generation":` {
		t.Fatal("ambiguous evidence lost or error leaked", err)
	}
	got, _ = os.ReadFile(calls)
	if string(got) != expected+"x" {
		t.Fatal("insert retried")
	}
}

// Once dispatch has happened, even an incomplete original insertion response
// must survive a later process error. It is evidence, never proof of success.
func TestControlBucketInsertRetainsAmbiguousOriginalResponse(t *testing.T) {
	for _, mode := range []string{"stderr", "stderr overflow", "nonzero", "cancel", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			boundary := mustProcessBoundary(t, helperExecutable(t))
			dir := t.TempDir()
			python := filepath.Join(dir, "python")
			marker := filepath.Join(dir, "dispatched")
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			original := `{"generation":"1234567890123456","name":"example-control"}`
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
			target := controlBucketInsertTargetFixture(t)
			go func() {
				raw, err := boundary.insertProvisionedControlBucket(ctx, runtime, target)
				done <- outcome{raw, err}
			}()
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
			if got.err != errControlBucketInsert {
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
