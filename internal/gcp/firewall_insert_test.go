// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func firewallTargetFixture(t *testing.T) (sdkFirewallInsertTarget, []byte, []byte, time.Time) {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := provisionedFirewallBody{Description: "ctrldb-provision/v1 review=" + strings.Repeat("a", 64), Name: "example-iap", Network: "projects/example-project/global/networks/example-network", Direction: "INGRESS", Priority: 1000, SourceRanges: []string{"35.235.240.0/20"}, TargetServiceAccounts: []string{"example-host@example-project.iam.gserviceaccount.com"}, Allowed: []provisionedFirewallAllow{{"tcp", []string{"22"}}}, LogConfig: provisionedFirewallLog{Enable: true}}
	body, _ := json.Marshal(b)
	target := sdkFirewallInsertTarget{"operator@example.invalid", "example-project", "11111111-2222-4333-8444-555555555555", "2001", body}
	prefix := "https://www.googleapis.com/compute/v1/projects/example-project/global"
	op, _ := json.Marshal(map[string]any{"kind": "compute#operation", "id": "9006", "name": "operation-example-firewall", "selfLink": prefix + "/operations/operation-example-firewall", "targetId": "7001", "targetLink": prefix + "/firewalls/example-iap", "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100})
	b.Network = prefix + "/networks/example-network"
	b.LogConfig.Metadata = "INCLUDE_ALL_METADATA"
	resource, _ := json.Marshal(provisionedFirewallWire{provisionedFirewallBody: b, ID: "7001", Kind: "compute#firewall", SelfLink: prefix + "/firewalls/example-iap", Created: at})
	return target, op, resource, at
}
func TestFirewallExactRequestAndOriginalReadback(t *testing.T) {
	target, op, resource, at := firewallTargetFixture(t)
	submission, err := parseFirewallSubmission(op, target, at, at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var wire networkSubmissionWire
	_ = json.Unmarshal(op, &wire)
	if _, err := matchProvisionedFirewall(resource, submission, wire); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"35.235.240.0/20", "0.0.0.0/0"}, {`"ports":["22"]`, `"ports":[]`}, {`"priority":1000`, `"priority":0`}, {`"enable":true`, `"enable":false`}, {"example-host@example-project", "example-host@foreign-project"}, {`"disabled":false`, `"disabled":true`}, {`"description":`, `"unknown":true,"description":`}} {
		changed := target
		changed.Body = []byte(strings.Replace(string(target.Body), pair[0], pair[1], 1))
		if string(changed.Body) == string(target.Body) {
			t.Fatal("unchanged fixture")
		}
		if changed.valid() {
			t.Fatal("unsafe insertion payload", pair[0])
		}
	}
	for _, pair := range [][2]string{{`"id":"7001"`, `"id":"7999"`}, {`"id":"7001"`, `"id":"7001","id":"7001"`}, {`"disabled":false`, `"Disabled":false`}, {`"disabled":false`, `"disabled":null`}, {`"priority":1000`, `"priority":999`}, {"35.235.240.0/20", "0.0.0.0/0"}, {`"ports":["22"]`, `"ports":[]`}, {"/networks/example-network", "/networks/foreign"}, {`"direction":"INGRESS"`, `"direction":"EGRESS"`}, {`"enable":true`, `"enable":false`}, {"INCLUDE_ALL_METADATA", "EXCLUDE_ALL_METADATA"}, {"example-host@example-project", "foreign-host@example-project"}, {`"kind":"compute#firewall"`, `"kind":"compute#firewall","sourceTags":["foreign"]`}, {"2026-01-01T00:00:00Z", "2025-01-01T00:00:00Z"}} {
		changed := strings.Replace(string(resource), pair[0], pair[1], 1)
		if changed == string(resource) {
			t.Fatal("unchanged resource fixture", pair)
		}
		if _, err := matchProvisionedFirewall([]byte(changed), submission, wire); err == nil {
			t.Fatal("unsafe readback", pair[0])
		}
	}
	for _, pair := range [][2]string{{"/firewalls/example-iap", "/networks/example-iap"}, {`"targetId":"7001"`, `"targetId":"invalid"`}, {"11111111-2222-4333-8444-555555555555", "11111111-2222-4333-8444-666666666666"}, {`"status":"DONE"`, `"status":"UNKNOWN"`}, {`"progress":100`, `"progress":null`}, {`"id":"9006"`, `"Id":"9006"`}, {`"operationType":"insert"`, `"operationType":"delete"`}} {
		changed := strings.Replace(string(op), pair[0], pair[1], 1)
		if changed == string(op) {
			t.Fatal("unchanged operation fixture")
		}
		if _, err := parseFirewallSubmission([]byte(changed), target, at, at.Add(time.Second)); err == nil {
			t.Fatal("unbound operation", pair[0])
		}
	}
}

func TestFirewallPermissionContextAllowsOnlyExactCreateParent(t *testing.T) {
	target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{Principal: "operator@example.invalid", Permission: "compute.firewalls.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project", ResourceName: "projects/example-project/global/firewalls/example-iap", ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/Firewall"}}
	if !target.valid() {
		t.Fatal("exact firewall create rejected")
	}
	for _, mutate := range []func(*sdkIAMContextTarget){func(t *sdkIAMContextTarget) { t.Probe.Permission = "compute.firewalls.delete" }, func(t *sdkIAMContextTarget) {
		t.Probe.ResourceName = "projects/foreign-project/global/firewalls/example-iap"
	}, func(t *sdkIAMContextTarget) {
		t.Probe.FullResourceName = "//cloudresourcemanager.googleapis.com/projects/foreign-project"
	}, func(t *sdkIAMContextTarget) { t.Probe.ResourceType = "compute.googleapis.com/Network" }, func(t *sdkIAMContextTarget) {
		t.Probe.ResourceName = "projects/example-project/global/firewalls/example-iap/extra"
	}} {
		changed := target
		mutate(&changed)
		if changed.valid() {
			t.Fatal("arbitrary parent relation accepted")
		}
	}
}

func TestFirewallPermissionsMatchSanitizedLiveDecisions(t *testing.T) {
	for _, kind := range []string{"create", "parent"} {
		resource := "projects/example-project/global/firewalls/example-iap"
		lookup := "//cloudresourcemanager.googleapis.com/projects/example-project"
		permission := "compute.firewalls.create"
		typ := "compute.googleapis.com/Firewall"
		if kind == "parent" {
			resource = "projects/example-project/global/networks/2001"
			lookup = "//compute.googleapis.com/" + resource
			permission = "compute.networks.updatePolicy"
			typ = "compute.googleapis.com/Network"
		}
		target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{Principal: "operator@example.invalid", Permission: permission, FullResourceName: lookup, ResourceName: resource, ResourceService: "compute.googleapis.com", ResourceType: typ}}
		raw, err := os.ReadFile("testdata/firewall-" + kind + "-permissions-granted.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseBackupAccessDecision(raw, target, backupAccessGranted); err != nil {
			t.Fatal(kind, err)
		}
		for _, pair := range [][2]string{{"example-project", "foreign-project"}, {"CAN_ACCESS", "CANNOT_ACCESS"}, {"PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO"}, {permission, "compute.firewalls.delete"}} {
			changed := strings.Replace(string(raw), pair[0], pair[1], 1)
			if changed == string(raw) {
				t.Fatal("unchanged fixture")
			}
			if _, err := parseBackupAccessDecision([]byte(changed), target, backupAccessGranted); err == nil {
				t.Fatal("unbound permission")
			}
		}
	}
}
