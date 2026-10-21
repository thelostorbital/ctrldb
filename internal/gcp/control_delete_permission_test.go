// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func controlDeletePermissionFixture(t *testing.T, target sdkControlDeletePermissionTarget) string {
	t.Helper()
	v := controlDeletePermission{Target: target}
	v.Response.Kind = "storage#testIamPermissionsResponse"
	v.Response.Permissions = []string{"storage.objects.delete"}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
func controlDeleteTargetFixture() sdkControlDeletePermissionTarget {
	return sdkControlDeletePermissionTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Bucket: "example-control", Environment: "example"}
}
func TestControlDeletePermissionRejectsIncompleteOrUnboundEvidence(t *testing.T) {
	target := controlDeleteTargetFixture()
	raw := controlDeletePermissionFixture(t, target)
	if _, err := parseControlDeletePermission([]byte(raw), target); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "operator@example.invalid", "foreign@example.invalid", 1),
		strings.Replace(raw, "example-project", "foreign-project", 1),
		strings.Replace(raw, "123456789", "987654321", 1),
		strings.Replace(raw, "example-control", "foreign-control", 1),
		strings.Replace(raw, `"environment":"example"`, `"environment":"foreign"`, 1),
		strings.Replace(raw, `["storage.objects.delete"]`, `[]`, 1),
		strings.Replace(raw, `["storage.objects.delete"]`, `null`, 1),
		strings.Replace(raw, `["storage.objects.delete"]`, `["storage.objects.get"]`, 1),
		strings.Replace(raw, `["storage.objects.delete"]`, `["storage.objects.delete","storage.objects.delete"]`, 1),
		strings.Replace(raw, `"permissions":`, `"Permissions":`, 1),
		strings.Replace(raw, `"kind":`, `"extra":true,"kind":`, 1),
		strings.Replace(raw, `"kind":`, `"kind":"foreign","kind":`, 1),
		strings.Replace(raw, `"storage#testIamPermissionsResponse"`, `"foreign"`, 1),
		raw + `{}`, `null`, strings.Repeat(" ", 4097),
	} {
		got, err := parseControlDeletePermission([]byte(bad), target)
		if err == nil || got.Target.Account != "" || got.Response.Permissions != nil {
			t.Fatal("unsafe or partial permission evidence", bad, err)
		}
	}
	for _, mutate := range []func(*sdkControlDeletePermissionTarget){
		func(v *sdkControlDeletePermissionTarget) {
			v.Account = "user:operator@example.invalid"
		},
		func(v *sdkControlDeletePermissionTarget) { v.Project = "" },
		func(v *sdkControlDeletePermissionTarget) { v.ProjectNumber = "" },
		func(v *sdkControlDeletePermissionTarget) { v.Bucket = "../foreign" },
		func(v *sdkControlDeletePermissionTarget) { v.Environment = "../foreign" },
		func(v *sdkControlDeletePermissionTarget) { v.Environment = "" },
	} {
		bad := target
		mutate(&bad)
		if bad.valid() {
			t.Fatal("unsafe target", bad)
		}
	}
}
func TestControlDeletePermissionUsesPinnedReadBoundary(t *testing.T) {
	target := controlDeleteTargetFixture()
	raw := controlDeletePermissionFixture(t, target)
	for _, fault := range []string{"none", "absent", "warning", "failure", "canceled", "foreign identity", "invalid target"} {
		t.Run(fault, func(t *testing.T) {
			response := raw
			if fault == "absent" {
				response = strings.Replace(raw, `["storage.objects.delete"]`, `[]`, 1)
			}
			script := "printf '%s' '" + response + "'\n"
			if fault == "warning" {
				script += "printf 'SYNTHETIC_SECRET' >&2\n"
			}
			if fault == "failure" {
				script += "exit 1\n"
			}
			c, runtime, request := pricingBridgeFixture(t, script)
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: request}
			input := target
			if fault == "foreign identity" {
				input.Account = "foreign@example.invalid"
			}
			if fault == "invalid target" {
				input.Environment = "../foreign"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := reader.readControlDeletePermission(ctx, input)
			if (err == nil) != (fault == "none") {
				t.Fatal(err)
			}
			if err != nil && (got.Target.Account != "" || strings.Contains(err.Error(), "SYNTHETIC_SECRET")) {
				t.Fatal("partial/private evidence escaped")
			}
		})
	}
}
