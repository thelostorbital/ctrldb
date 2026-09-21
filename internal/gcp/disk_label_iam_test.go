// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func diskLabelFixture(t *testing.T, target diskLabelIAMTarget, overall, allow, deny, boundary string) string {
	t.Helper()
	var decision projectIAMDecision
	raw := strings.ReplaceAll(projectIAMResult(overall, allow, deny, boundary), "compute.networks.create", "compute.disks.setLabels")
	if err := json.Unmarshal([]byte(raw), &decision); err != nil {
		t.Fatal(err)
	}
	decision.Tuple.Principal = target.Account
	decision.Tuple.Resource = "//cloudresourcemanager.googleapis.com/projects/" + target.Project
	value, err := json.Marshal(map[string]any{"decision": decision, "conditionContext": map[string]any{"resource": map[string]string{"name": "projects/" + target.Project + "/zones/" + target.Zone + "/disks/" + target.Name, "service": "compute.googleapis.com", "type": iamResourceTypeDisk}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}
func TestDiskLabelIAMRejectsUnboundContextAndIncompleteDecisions(t *testing.T) {
	target := diskLabelIAMTarget{"operator@example.invalid", "example-project", "us-central1-a", "test-data"}
	raw := diskLabelFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	if got, err := parseDiskLabelIAM([]byte(raw), target); err != nil || !got.Decision.granted() {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "test-data", "foreign-data", 1), strings.Replace(raw, "us-central1-a", "us-east1-b", 1), strings.Replace(raw, iamResourceTypeDisk, iamResourceTypeInstance, 1), strings.Replace(raw, "compute.disks.setLabels", "compute.disks.create", 1), strings.Replace(raw, "operator@example.invalid", "other@example.invalid", 1), strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_UNKNOWN_INFO"`, 1), strings.Replace(raw, `"conditionContext":`, `"ConditionContext":`, 1), strings.Replace(raw, `"name":`, `"name":"foreign","name":`, 1), raw + `{}`,
	} {
		if _, err := parseDiskLabelIAM([]byte(bad), target); err == nil {
			t.Fatal("unbound or contradictory response accepted")
		}
	}
	for _, state := range []string{"NOT_ALLOWED", "UNKNOWN_INFO"} {
		overall := "CANNOT_ACCESS"
		if state == "UNKNOWN_INFO" {
			overall = "UNKNOWN_INFO"
		}
		got, err := parseDiskLabelIAM([]byte(diskLabelFixture(t, target, overall, "GRANTED", "NOT_DENIED", state)), target)
		if err != nil || got.Decision.granted() {
			t.Fatal("negative boundary treated as grant", err)
		}
	}
}
func TestDiskLabelIAMBridgePinsRuntimeAndClosedTarget(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '%s' '{}'\n")
	target := diskLabelIAMTarget{"operator@example.invalid", "example-project", "us-central1-a", "test-data"}
	if _, err := c.boundary.runSDKDiskLabelIAM(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*diskLabelIAMTarget){func(v *diskLabelIAMTarget) { v.Account = "" }, func(v *diskLabelIAMTarget) { v.Project = "../foreign" }, func(v *diskLabelIAMTarget) { v.Zone = "us-central1" }, func(v *diskLabelIAMTarget) { v.Name = "other/disk" }} {
		bad := target
		mutate(&bad)
		if _, err := c.boundary.runSDKDiskLabelIAM(context.Background(), request, runtime, bad); err == nil {
			t.Fatal("invalid context admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKDiskLabelIAM(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKDiskLabelIAM(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement interpreter admitted")
	}
}
