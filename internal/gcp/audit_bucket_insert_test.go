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

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func auditBucketInsertTargetFixture(t *testing.T) sdkAuditBucketInsertTarget {
	t.Helper()
	_, _, approval, _, _ := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.AuditBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	return sdkAuditBucketInsertTarget{Account: approval.Scope().Account, Project: request.Project, Body: request.Body}
}

func TestAuditBucketInsertRejectsUnreviewedSettings(t *testing.T) {
	good := auditBucketInsertTargetFixture(t)
	if !good.valid() || sdkControlBucketInsertTarget(good).valid() {
		t.Fatal("audit/control profiles conflated")
	}
	controlTarget := controlBucketInsertTargetFixture(t)
	if sdkAuditBucketInsertTarget(controlTarget).valid() {
		t.Fatal("control profile admitted for audit")
	}
	for _, fault := range []string{"account", "project", "name", "location", "class", "public", "uniform", "versioning", "soft delete", "labels", "retention", "lifecycle", "unknown", "duplicate", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			target := good
			var b provisionedControlBucketBody
			if json.Unmarshal(target.Body, &b) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "account":
				target.Account = ""
			case "project":
				target.Project = "../foreign"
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
				b.SoftDeletePolicy.RetentionDurationSeconds = "2592000"
			case "labels":
				b.Labels["extra"] = "unreviewed"
			}
			target.Body, _ = json.Marshal(b)
			switch fault {
			case "retention":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			case "lifecycle":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"lifecycle":{"rule":[]}}`)...)
			case "unknown":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"unexpected":true}`)...)
			case "duplicate":
				target.Body = append([]byte(`{"name":"other",`), target.Body[1:]...)
			case "null":
				target.Body = []byte(`null`)
			case "trailing":
				target.Body = append(target.Body, '\n')
			}
			if target.valid() {
				t.Fatal("unsafe initial audit request accepted")
			}
		})
	}
}

func TestAuditBucketInsertPinsTargetAndPreservesAmbiguousResult(t *testing.T) {
	boundary := mustProcessBoundary(t, helperExecutable(t))
	target := auditBucketInsertTargetFixture(t)
	dir := t.TempDir()
	python, calls := filepath.Join(dir, "python"), filepath.Join(dir, "calls")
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
	raw, err := boundary.insertProvisionedAuditBucket(context.Background(), runtime, target)
	if err != nil || string(raw) != `{"generation":"1234567890123456"}` {
		t.Fatal("audit response lost", err)
	}
	encoded, _ := json.Marshal(target)
	expected := controlBucketInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
	got, err := os.ReadFile(calls)
	if err != nil || string(got) != expected {
		t.Fatal("program or target changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundary.insertProvisionedAuditBucket(ctx, runtime, target); err == nil {
		t.Fatal("canceled audit insert dispatched")
	}
	if _, err := boundary.insertProvisionedControlBucket(context.Background(), runtime, sdkControlBucketInsertTarget(target)); err == nil {
		t.Fatal("audit profile dispatched through control")
	}
	wrong := sdkAuditBucketInsertTarget(controlBucketInsertTargetFixture(t))
	if _, err := boundary.insertProvisionedAuditBucket(context.Background(), runtime, wrong); err == nil {
		t.Fatal("control profile dispatched through audit")
	}
	replacement := python + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, python); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.insertProvisionedAuditBucket(context.Background(), runtime, target); err == nil {
		t.Fatal("replaced interpreter accepted")
	}
	got, _ = os.ReadFile(calls)
	if string(got) != expected {
		t.Fatal("rejected request dispatched")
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
	raw, err = boundary.insertProvisionedAuditBucket(context.Background(), runtime, target)
	if err != errAuditBucketInsert || string(raw) != `{"generation":` {
		t.Fatal("partial response lost or error leaked", err)
	}
	got, _ = os.ReadFile(calls)
	if string(got) != expected+"x" {
		t.Fatal("audit insertion retried")
	}
}
