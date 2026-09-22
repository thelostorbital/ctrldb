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

func subnetPermissionsFixture(t *testing.T) (subnetPermissionsTarget, string) {
	t.Helper()
	target := subnetPermissionsTarget{"operator@example.invalid", "example-project", "us-central1", "ctrldb-example-subnet", "2001"}
	var create diskLabelIAMWire
	raw := networkCreateIAMFixture(t, networkCreateIAMTarget{target.Account, target.Project, target.Name}, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	if json.Unmarshal([]byte(raw), &create) != nil {
		t.Fatal("fixture")
	}
	create.Context.Resource.Name = "projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet"
	create.Context.Resource.Type = "compute.subnetworks"
	create.Decision.Tuple.Permission = "compute.subnetworks.create"
	parent := create
	parent.Context.Resource.Name = "projects/example-project/global/networks/2001"
	parent.Context.Resource.Type = "compute.networks"
	parent.Decision.Tuple.Resource = "//compute.googleapis.com/projects/example-project/global/networks/2001"
	parent.Decision.Tuple.Permission = "compute.networks.updatePolicy"
	encoded, err := json.Marshal(subnetPermissionsWire{create, parent})
	if err != nil {
		t.Fatal(err)
	}
	return target, string(encoded)
}
func TestSubnetPermissionsRequireBothExactContexts(t *testing.T) {
	target, raw := subnetPermissionsFixture(t)
	got, err := parseSubnetPermissions([]byte(raw), target)
	if err != nil || !got.granted() {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(raw, "/networks/2001", "/networks/2999"),
		strings.ReplaceAll(raw, "/networks/2001", "/networks/named-parent"),
		strings.ReplaceAll(raw, "us-central1", "us-east1"),
		strings.ReplaceAll(raw, "ctrldb-example-subnet", "other-subnet"),
		strings.ReplaceAll(raw, "example-project", "foreign-project"),
		strings.ReplaceAll(raw, "compute.networks.updatePolicy", "compute.networks.get"),
		strings.ReplaceAll(raw, "compute.subnetworks", "compute.googleapis.com/Subnetwork"),
		strings.ReplaceAll(raw, "operator@example.invalid", "other@example.invalid"),
		strings.Replace(raw, `"parent":`, `"Parent":`, 1),
		strings.Replace(raw, `"parent":`, `"extra":true,"parent":`, 1),
		strings.Replace(raw, `"create":`, `"create":null,"create":`, 1),
		strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_UNKNOWN_INFO"`, 1),
		raw + "{}", "{}", "null",
	} {
		if _, err := parseSubnetPermissions([]byte(bad), target); err == nil {
			t.Fatal("unbound or incomplete permission accepted")
		}
	}
	for _, field := range []string{"create", "parent"} {
		wire := got
		decision := &wire.Create.Decision
		if field == "parent" {
			decision = &wire.Parent.Decision
		}
		decision.Overall = "UNKNOWN_INFO"
		decision.Boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		denied, err := parseSubnetPermissions(raw, target)
		if err != nil || denied.granted() {
			t.Fatal("unknown became grant", err)
		}
	}
}
func TestSubnetPermissionsBridgePinsScopeAndRuntime(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '%s' '{}'\n")
	target, _ := subnetPermissionsFixture(t)
	if _, err := c.boundary.runSDKSubnetPermissions(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*subnetPermissionsTarget){func(v *subnetPermissionsTarget) { v.NetworkID = "parent-name" }, func(v *subnetPermissionsTarget) { v.NetworkID = "0" }, func(v *subnetPermissionsTarget) { v.Region = "" }, func(v *subnetPermissionsTarget) { v.Name = "../other" }, func(v *subnetPermissionsTarget) { v.Account = "" }, func(v *subnetPermissionsTarget) { v.Project = "../foreign" }} {
		v := target
		change(&v)
		if _, err := c.boundary.runSDKSubnetPermissions(context.Background(), request, runtime, v); err == nil {
			t.Fatal("invalid scope admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKSubnetPermissions(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled context admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKSubnetPermissions(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement runtime admitted")
	}
}
func TestSubnetPermissionsReadRequiresStableCompleteEvidence(t *testing.T) {
	for _, fault := range []string{"none", "unknown", "drift", "missing boundary", "provider failure", "expired", "clock reversal", "canceled", "wrong region", "project drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			target, raw := subnetPermissionsFixture(t)
			if fault == "unknown" {
				raw = strings.ReplaceAll(raw, `"overall":"CAN_ACCESS"`, `"overall":"UNKNOWN_INFO"`)
				raw = strings.ReplaceAll(raw, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
			}
			if fault == "missing boundary" {
				raw = strings.ReplaceAll(raw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + raw + "'\n"
			if fault == "drift" {
				other := strings.ReplaceAll(raw, "/networks/2001", "/networks/2999")
				program = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/sub-once\" ]; then printf '%s' '" + other + "'; else touch \"$CLOUDSDK_CONFIG/sub-once\"; printf '%s' '" + raw + "'; fi\n"
			}
			if fault == "provider failure" {
				program = "#!/bin/sh\nprintf SYNTHETIC_SECRET >&2\nexit 1\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			common := commandContext{account: target.Account, project: target.Project, region: target.Region, projectNumber: "123456789"}
			if fault == "wrong region" {
				common.region = "us-east1"
			}
			if fault == "project drift" {
				scriptResponse(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`, 0)
			}
			if fault == "expired" || fault == "clock reversal" {
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls > 2 {
						if fault == "expired" {
							return fixedClock().Add(time.Hour)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.readSubnetPermissions(ctx, common, target, fixedClock().Add(30*time.Second))
			if fault == "none" {
				if err != nil || !got.granted() {
					t.Fatal(err)
				}
			} else if fault == "unknown" {
				if err != nil || got.granted() {
					t.Fatal("unknown granted", err)
				}
			} else if err == nil || got.granted() {
				t.Fatal("unsafe evidence")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			calls := commandLog(t, sdk)
			if (fault == "canceled" || fault == "wrong region") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("mutation")
				}
			}
		})
	}
}
