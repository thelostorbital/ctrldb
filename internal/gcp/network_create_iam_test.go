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

func networkCreateIAMFixture(t *testing.T, target networkCreateIAMTarget, overall, allow, deny, boundary string) string {
	t.Helper()
	var decision projectIAMDecision
	raw := projectIAMResult(overall, allow, deny, boundary)
	if err := json.Unmarshal([]byte(raw), &decision); err != nil {
		t.Fatal(err)
	}
	decision.Tuple.Principal = target.Account
	decision.Tuple.Resource = "//cloudresourcemanager.googleapis.com/projects/" + target.Project
	value, err := json.Marshal(map[string]any{"decision": decision, "conditionContext": map[string]any{"resource": map[string]string{"name": "projects/" + target.Project + "/global/networks/" + target.Name, "service": "compute", "type": "compute.networks"}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}
func TestNetworkCreateIAMRejectsUnboundContextAndIncompleteDecisions(t *testing.T) {
	target := networkCreateIAMTarget{"operator@example.invalid", "example-project", "test-network"}
	raw := networkCreateIAMFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	if got, err := parseNetworkCreateIAM([]byte(raw), target); err != nil || !got.Decision.granted() {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "test-network", "foreign-network", 1), strings.Replace(raw, "compute.networks", "compute.googleapis.com/Network", 1), strings.Replace(raw, "compute.networks.create", "compute.networks.delete", 1), strings.Replace(raw, "operator@example.invalid", "other@example.invalid", 1), strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_UNKNOWN_INFO"`, 1), strings.Replace(raw, `"conditionContext":`, `"ConditionContext":`, 1), strings.Replace(raw, `"name":`, `"name":"foreign","name":`, 1), raw + `{}`,
	} {
		if _, err := parseNetworkCreateIAM([]byte(bad), target); err == nil {
			t.Fatal("unbound or contradictory response accepted")
		}
	}
	for _, state := range []string{"NOT_ALLOWED", "UNKNOWN_INFO"} {
		overall := "CANNOT_ACCESS"
		if state == "UNKNOWN_INFO" {
			overall = "UNKNOWN_INFO"
		}
		got, err := parseNetworkCreateIAM([]byte(networkCreateIAMFixture(t, target, overall, "GRANTED", "NOT_DENIED", state)), target)
		if err != nil || got.Decision.granted() {
			t.Fatal("negative boundary treated as grant", err)
		}
	}
}
func TestNetworkCreateIAMBridgePinsRuntimeAndClosedTarget(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '%s' '{}'\n")
	target := networkCreateIAMTarget{"operator@example.invalid", "example-project", "test-network"}
	if _, err := c.boundary.runSDKNetworkCreateIAM(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*networkCreateIAMTarget){func(v *networkCreateIAMTarget) { v.Account = "" }, func(v *networkCreateIAMTarget) { v.Project = "../foreign" }, func(v *networkCreateIAMTarget) { v.Name = "other/disk" }} {
		bad := target
		mutate(&bad)
		if _, err := c.boundary.runSDKNetworkCreateIAM(context.Background(), request, runtime, bad); err == nil {
			t.Fatal("invalid context admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKNetworkCreateIAM(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKNetworkCreateIAM(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement interpreter admitted")
	}
}
