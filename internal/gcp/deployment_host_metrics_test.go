// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// hostMetricsSDKReply creates the metric-writer role, then its single binding.
func hostMetricsSDKReply(t *testing.T, state *storageFactorySDKState, target sdkHostAccessTarget, persist func()) any {
	t.Helper()
	if target.Kind == "host-metrics-role" {
		if state.HostMetricsRole != nil || state.Backup["dr-backup-deny"] == nil {
			t.Fatal("metrics role out of order or replayed")
		}
		var request provision.HostReadRoleBody
		if json.Unmarshal(target.Body, &request) != nil {
			t.Fatal("metrics role body")
		}
		role := map[string]any{"name": "projects/" + target.Project + "/roles/" + request.RoleID, "title": request.Role.Title, "description": request.Role.Description, "includedPermissions": request.Role.IncludedPermissions, "stage": "GA", "etag": "AQAD"}
		state.HostMetricsRole = role
		state.Events = append(state.Events, "host-metrics-role")
		raw, _ := json.Marshal(role)
		scriptResponse(t, state.SDK, "iam_roles_describe_"+request.RoleID, string(raw), 0)
		persist()
		return role
	}
	if state.HostMetricsRole == nil || state.MetricsPolicy != nil {
		t.Fatal("metrics binding sequence")
	}
	var policy map[string]any
	if json.Unmarshal(target.Body, &policy) != nil {
		t.Fatal("metrics policy body")
	}
	policy["etag"] = "AwAD"
	state.MetricsPolicy = policy
	state.Events = append(state.Events, "host-metrics-binding")
	raw, _ := json.Marshal(policy)
	scriptResponse(t, state.SDK, "projects_get-iam-policy_"+target.Project, string(raw), 0)
	persist()
	return projectPolicySDKResponse(policy)
}

// verifyConnectedHostMetrics grants metric writes after protected storage and
// checks original custody, unconditional single-member binding and replay.
func verifyConnectedHostMetrics(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string) bool {
	t.Helper()
	if _, err := result.createHostMetrics(context.Background()); err != nil {
		t.Fatal("host metrics grant", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("metrics provider state")
	}
	var events []string
	for _, e := range state.Events {
		if strings.HasPrefix(e, "host-metrics-") {
			events = append(events, e)
		}
	}
	if !slices.Equal(events, []string{"host-metrics-role", "host-metrics-binding"}) || result.provider.phase != "host-metrics-verified" || len(result.HostMetrics.JSON()) == 0 {
		t.Fatal("metrics grant sequence", events, result.provider.phase)
	}
	var bindings []struct {
		Role      string         `json:"role"`
		Members   []string       `json:"members"`
		Condition map[string]any `json:"condition"`
	}
	encoded, _ := json.Marshal(state.MetricsPolicy["bindings"])
	_ = json.Unmarshal(encoded, &bindings)
	found := 0
	for _, b := range bindings {
		if strings.Contains(b.Role, "/roles/ctrldbHostMetrics_") {
			found++
			if len(b.Members) != 1 || !strings.HasPrefix(b.Members[0], "serviceAccount:") || b.Condition != nil {
				t.Fatal("metrics binding widened or conditioned", b)
			}
		}
	}
	if found != 1 {
		t.Fatal("metrics binding count", found)
	}
	before, _ := os.ReadFile(path)
	if _, err := result.createHostMetrics(context.Background()); err == nil {
		t.Fatal("metrics grant replay")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("metrics replay changed provider")
	}
	return true
}

func TestHostMetricsPolicyMergeAddsOneUnconditionalBinding(t *testing.T) {
	binding, _ := json.Marshal(provision.HostMetricsBindingBody{Role: "projects/example-project/roles/ctrldbHostMetrics_db_host", Members: []string{"serviceAccount:db-host@example-project.iam.gserviceaccount.com"}})
	prior := []byte(`{"bindings":[{"role":"roles/owner","members":["user:operator@example.invalid"]}],"etag":"AgAC","version":3}`)
	before, wanted, err := hostMetricsMergedPolicy("example-project", prior, binding)
	if err != nil || before.Etag != "AgAC" || wanted.Version != 3 || len(wanted.Bindings) != 2 {
		t.Fatal("merge", err, wanted)
	}
	for name, edit := range map[string]func(*provision.HostMetricsBindingBody){
		"predefined role": func(b *provision.HostMetricsBindingBody) { b.Role = "roles/monitoring.metricWriter" },
		"foreign member": func(b *provision.HostMetricsBindingBody) {
			b.Members = []string{"serviceAccount:db-host@other-project.iam.gserviceaccount.com"}
		},
		"user member": func(b *provision.HostMetricsBindingBody) { b.Members = []string{"user:operator@example.invalid"} },
		"two members": func(b *provision.HostMetricsBindingBody) {
			b.Members = append(b.Members, "serviceAccount:other@example-project.iam.gserviceaccount.com")
		},
		"observer role": func(b *provision.HostMetricsBindingBody) {
			b.Role = "projects/example-project/roles/ctrldbHostRead_db_host"
		},
	} {
		var b provision.HostMetricsBindingBody
		_ = json.Unmarshal(binding, &b)
		edit(&b)
		raw, _ := json.Marshal(b)
		if _, _, err := hostMetricsMergedPolicy("example-project", prior, raw); err == nil {
			t.Fatal("unsafe metrics binding admitted", name)
		}
	}
	existing := []byte(`{"bindings":[{"role":"projects/example-project/roles/ctrldbHostMetrics_db_host","members":["serviceAccount:other@example-project.iam.gserviceaccount.com"]}],"etag":"AgAC","version":3}`)
	if _, _, err := hostMetricsMergedPolicy("example-project", existing, binding); err == nil {
		t.Fatal("existing metrics role binding adopted")
	}
}

func TestHostMetricsRequiresVerifiedProtectedStorage(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {provider: &approvedPrivateNetwork{phase: "escrow-verified"}}} {
		if raw, err := r.createHostMetrics(context.Background()); err == nil || len(raw) != 0 {
			t.Fatal("metrics grant without protected storage")
		}
	}
	role := provision.HostReadRoleBody{RoleID: "ctrldbHostMetrics_db_host"}
	role.Role.Title, role.Role.Description, role.Role.Stage = "CtrlDB host health metrics writer", "ctrldb-provision/v1 review="+strings.Repeat("a", 64), "GA"
	role.Role.IncludedPermissions = []string{"monitoring.timeSeries.create"}
	if !validHostMetricsRole(role) {
		t.Fatal("reviewed metrics role refused")
	}
	for name, edit := range map[string]func(*provision.HostReadRoleBody){
		"widened": func(r *provision.HostReadRoleBody) {
			r.Role.IncludedPermissions = append(r.Role.IncludedPermissions, "monitoring.alertPolicies.delete")
		},
		"observer id":  func(r *provision.HostReadRoleBody) { r.RoleID = "ctrldbHostRead_db_host" },
		"beta":         func(r *provision.HostReadRoleBody) { r.Role.Stage = "BETA" },
		"other marker": func(r *provision.HostReadRoleBody) { r.Role.Description = "manual" },
	} {
		changed := role
		changed.Role.IncludedPermissions = slices.Clone(role.Role.IncludedPermissions)
		edit(&changed)
		if validHostMetricsRole(changed) {
			t.Fatal("unsafe metrics role admitted", name)
		}
	}
}
