// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func batchFixture(t *testing.T) (sdkIAMContextBatchTarget, []backupAccessProbe, []backupAccessSDKFixture) {
	t.Helper()
	one := testIAMContextTarget()
	two := one
	two.Probe.Permission = "compute.instances.list"
	target := sdkIAMContextBatchTarget{Account: one.Account, Project: one.Project, ProjectNumber: "123456789", Probes: []IAMProbe{one.Probe, two.Probe}}
	var probes []backupAccessProbe
	var rows []backupAccessSDKFixture
	for _, p := range target.Probes {
		single := sdkIAMContextTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber, Probe: p}
		probes = append(probes, backupAccessProbe{Probe: p, Expectation: backupAccessGranted})
		rows = append(rows, backupAccessSDKFixture{single, iamContextFixture(t, single, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_NOT_ENFORCED")})
	}
	return target, probes, rows
}
func TestIAMContextBatchRejectsIncompleteOrUnboundMatrix(t *testing.T) {
	target, probes, rows := batchFixture(t)
	a, b := rows[0].Response, rows[1].Response
	for _, bad := range []string{"null", "[]", "[" + a + "]", "[" + a + "," + b + "," + b + "]", "[" + b + "," + a + "]", "[" + a + "," + a + "]", "[" + a + "," + strings.ReplaceAll(b, "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO") + "]", "[" + a + "," + strings.ReplaceAll(b, "operator@example.invalid", "foreign@example.invalid") + "]", "[" + a + "," + b + "]{}", "[" + a + ",null]"} {
		got, err := parseIAMContextBatch([]byte(bad), target, probes)
		if err == nil || got != nil {
			t.Fatal("partial or unbound matrix accepted")
		}
	}
	got, err := parseIAMContextBatch([]byte("["+a+","+b+"]"), target, probes)
	if err != nil || len(got) != 2 {
		t.Fatal("complete matrix rejected", err)
	}
	target.Probes = []IAMProbe{target.Probes[0], target.Probes[0]}
	target.Probes[1].StepID = "different-step"
	if target.valid() {
		t.Fatal("duplicate effective tuple admitted")
	}
	target.Probes = nil
	if target.valid() {
		t.Fatal("empty target admitted")
	}
	for n := 0; n < 17; n++ {
		target.Probes = append(target.Probes, probes[0].Probe)
	}
	if target.valid() {
		t.Fatal("oversize target admitted")
	}
}
func TestIAMContextBatchProcessBoundary(t *testing.T) {
	for _, fault := range []string{"none", "duplicate", "canceled", "warning", "failure", "replacement", "timeout", "oversize request", "unknown expectation"} {
		t.Run(fault, func(t *testing.T) {
			// Runtime discovery launches the instrumented Go fixture. Keep its setup
			// allowance separate from the permission process under test.
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			target, probes, rows := batchFixture(t)
			python := installBackupAccessSDK(t, c, sdk, rows)
			if fault == "warning" || fault == "failure" || fault == "timeout" {
				raw, err := os.ReadFile(python)
				if err != nil {
					t.Fatal(err)
				}
				if fault == "timeout" {
					raw = []byte(strings.Replace(string(raw), "#!/bin/sh\n", "#!/bin/sh\nsleep 5\n", 1))
				} else {
					raw = append(raw, []byte("printf 'SYNTHETIC_SECRET' >&2\n")...)
					if fault == "failure" {
						raw = append(raw, []byte("exit 1\n")...)
					}
				}
				if err := os.WriteFile(python, raw, 0700); err != nil {
					t.Fatal(err)
				}
			}
			reader, err := c.prepareBackupAccessReader(context.Background(), commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber})
			if err != nil {
				t.Fatal(err)
			}
			reader.request.Timeout = time.Second
			if fault == "replacement" {
				replacement := python + "-new"
				if os.WriteFile(replacement, []byte("#!/bin/sh\nexit 0\n"), 0700) != nil || os.Rename(replacement, python) != nil {
					t.Fatal("replacement fixture")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "duplicate" {
				probes[1] = probes[0]
			}
			if fault == "timeout" {
				reader.request.Timeout = 100 * time.Millisecond
			}
			if fault == "oversize request" {
				probes[0].Probe.StepID = strings.Repeat("x", 128<<10)
			}
			if fault == "unknown expectation" {
				probes[0].Expectation = "unknown"
			}
			before := len(commandLog(t, sdk))
			started := time.Now()
			got, err := reader.readDecisions(ctx, probes)
			if fault == "none" {
				if err != nil || len(got) != 2 {
					t.Fatal("matrix process failed", err)
				}
				if strings.Count(strings.Join(commandLog(t, sdk)[before:], "\n"), "sdk-context") != 1 {
					t.Fatal("matrix did not use exactly one process")
				}
			} else {
				if err == nil || got != nil {
					t.Fatal("failed process returned evidence")
				}
				if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("provider output leaked")
				}
			}
			if (fault == "duplicate" || fault == "canceled" || fault == "replacement" || fault == "oversize request" || fault == "unknown expectation") && len(commandLog(t, sdk)) != before {
				t.Fatal("invalid request invoked SDK")
			}
			if fault == "timeout" && time.Since(started) > 2*time.Second {
				t.Fatal("cancellation did not bound the process group")
			}
		})
	}
}
