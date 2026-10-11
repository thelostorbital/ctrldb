// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

func deploymentLockInsertTargetFixture(t *testing.T) sdkDeploymentLockInsertTarget {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	holder := control.BootstrapHolderV1{Account: storageTestAccount, WorkstationID: "ws-33333333333333333333333333333333", Hostname: "worker.example.invalid", PID: 4242, SessionID: "11111111111111111111111111111111"}
	record, err := control.NewHeldLockRecordV2(envelope, holder, "22222222222222222222222222222222", now, plan.Binding().ValidUntil, "0.1.1-dev")
	if err != nil {
		t.Fatal(err)
	}
	record.WorkflowID = domain.ProvisioningWorkflowID
	_, raw, err := control.SealLockRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	name, err := control.LockObjectName(record.Environment)
	if err != nil {
		t.Fatal(err)
	}
	return sdkDeploymentLockInsertTarget{Account: holder.Account, Project: record.Project, Bucket: "example-control", Object: name.String(), Content: raw}
}

func TestDeploymentLockInsertRejectsForeignAndNoncanonicalRecords(t *testing.T) {
	good := deploymentLockInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid request rejected")
	}
	for _, fault := range []string{"account", "project", "bucket", "object", "generation", "empty", "oversize", "unknown", "duplicate", "trailing", "hash", "harness", "holder", "release-create"} {
		t.Run(fault, func(t *testing.T) {
			v := good
			switch fault {
			case "account":
				v.Account = "other@example.invalid"
			case "project":
				v.Project = "foreign-project"
			case "bucket":
				v.Bucket = "../foreign"
			case "object":
				v.Object = "locks/foreign.json"
			case "generation":
				v.ExpectedGeneration = math.MaxUint64
			case "empty":
				v.Content = nil
			case "oversize":
				v.Content = make([]byte, 32769)
			case "unknown":
				v.Content = append([]byte(`{"unexpected":true,`), good.Content[1:]...)
			case "duplicate":
				v.Content = append([]byte(`{"schema":"LockRecordV2",`), good.Content[1:]...)
			case "trailing":
				v.Content = append(append([]byte(nil), good.Content...), '\n')
			default:
				r, err := control.ParseLockRecordV2(good.Content)
				if err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "hash":
					r.RecordSHA256 = strings.Repeat("f", 64)
				case "harness":
					r.WorkflowID = "WF-TEST-01"
				case "holder":
					r.Holder.Account = "other@example.invalid"
				case "release-create":
					r, err = control.ReleasedLockRecordV2(r, "0.1.1-dev")
					if err != nil {
						t.Fatal(err)
					}
				}
				if fault == "hash" {
					v.Content, _ = json.Marshal(r)
				} else {
					_, v.Content, err = control.SealLockRecordV2(r)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if v.valid() {
				t.Fatal("unsafe request accepted", fault)
			}
		})
	}
	r, err := control.ParseLockRecordV2(good.Content)
	if err != nil {
		t.Fatal(err)
	}
	released, err := control.ReleasedLockRecordV2(r, "0.1.1-dev")
	if err != nil {
		t.Fatal(err)
	}
	good.Content, err = json.Marshal(released)
	if err != nil {
		t.Fatal(err)
	}
	good.ExpectedGeneration = 1
	if !good.valid() {
		t.Fatal("conditional release rejected")
	}
}

func TestDeploymentLockInsertPinsProgramAndPreservesAmbiguousResponse(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := deploymentLockInsertTargetFixture(t)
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
	raw, err := boundary.insertDeploymentLock(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"generation":"1234567890123456"}` {
		t.Fatal("response lost", err)
	}
	encoded, _ := target.requestJSON()
	expected := deploymentLockInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	got, err := os.ReadFile(calls)
	if err != nil || string(got) != expected {
		t.Fatal("transport altered target/program", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertDeploymentLock(ctx, runtime, target); err == nil {
		t.Fatal("canceled input dispatched")
	}
	bad := target
	bad.Project = "../foreign"
	if _, err := boundary.insertDeploymentLock(context.Background(), runtime, bad); err == nil {
		t.Fatal("invalid target dispatched")
	}
	replacement := python + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, python); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.insertDeploymentLock(context.Background(), runtime, target); err == nil {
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
	raw, err = boundary.insertDeploymentLock(context.Background(), runtime, target)
	if err != errDeploymentLockInsert || string(raw) != `{"generation":` {
		t.Fatal("ambiguous evidence lost or error leaked", err)
	}
	got, _ = os.ReadFile(calls)
	if string(got) != expected+"x" {
		t.Fatal("insert retried")
	}
}

// Once dispatch has happened, even an incomplete original insertion response
// must survive a later process error. It is evidence, never proof of success.
func TestDeploymentLockInsertRetainsAmbiguousOriginalResponse(t *testing.T) {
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
			target := deploymentLockInsertTargetFixture(t)
			go func() {
				raw, err := boundary.insertDeploymentLock(ctx, runtime, target)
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
			if got.err != errDeploymentLockInsert {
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

func TestDeploymentLockSubmissionRequiresOriginalIdentityAndExactBytes(t *testing.T) {
	target := deploymentLockInsertTargetFixture(t)
	target.ExpectedGeneration = 123
	request, err := target.requestJSON()
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		CRC32C string `json:"crc32c"`
	}
	if json.Unmarshal(request, &req) != nil {
		t.Fatal("request")
	}
	now := fixedClock()
	wire := map[string]any{"bucket": target.Bucket, "name": target.Object, "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(target.Content)), "crc32c": req.CRC32C, "timeCreated": now.Format(time.RFC3339Nano), "contentType": "application/json"}
	encode := func(v map[string]any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	original := encode(wire)
	descriptor, err := parseDeploymentLockSubmission(original, target, now.Add(-time.Second), now.Add(time.Second))
	if err != nil || !descriptor.MatchesContent(target.Content) || descriptor.Generation != 124 {
		t.Fatal("valid response", err)
	}
	for _, fault := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c", "timeCreated", "contentType", "null", "missing", "duplicate", "unknown", "rollback", "late", "before", "after", "same-generation", "case", "number-generation", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			var v map[string]any
			if json.Unmarshal(original, &v) != nil {
				t.Fatal("fixture")
			}
			start, end := now.Add(-time.Second), now.Add(time.Second)
			switch fault {
			case "null":
				v["size"] = nil
			case "missing":
				delete(v, "size")
			case "unknown":
				v["foreign"] = true
			case "rollback":
				end = start.Add(-time.Second)
			case "late":
				end = start.Add(sdkCallTimeout + time.Second)
			case "before":
				v["timeCreated"] = start.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "after":
				v["timeCreated"] = end.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "same-generation":
				v["generation"] = "123"
			case "case":
				delete(v, "size")
				v["Size"] = strconv.Itoa(len(target.Content))
			case "number-generation":
				v["generation"] = 124
			case "duplicate", "oversize":
			default:
				v[fault] = "foreign"
			}
			raw := encode(v)
			if fault == "duplicate" {
				raw = append([]byte(`{"size":"1",`), raw[1:]...)
			}
			if fault == "oversize" {
				raw = append(raw, bytes.Repeat([]byte(" "), 16385)...)
			}
			if _, err := parseDeploymentLockSubmission(raw, target, start, end); err == nil {
				t.Fatal("invalid submission accepted", fault)
			}
		})
	}
}
