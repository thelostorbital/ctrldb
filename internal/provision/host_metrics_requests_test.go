// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestHostMetricsReviewGrantsOnlyTimeSeriesCreateToHost(t *testing.T) {
	plan, request := backupStoragePlanFixture(t, nil)
	requests, err := plan.HostMetricsRequests(request.Now)
	if err != nil || len(requests) != 2 || requests[0].ResourceID != "host-metrics-role" || requests[1].ResourceID != "host-metrics-binding" || requests[0].Collection != "roles" || requests[1].Collection != "projectIamPolicy" {
		t.Fatal("host metrics review", err)
	}
	var role HostReadRoleBody
	var binding HostMetricsBindingBody
	if json.Unmarshal(requests[0].Body, &role) != nil || json.Unmarshal(requests[1].Body, &binding) != nil {
		t.Fatal("bodies")
	}
	c := request.Configuration
	if role.RoleID != HostMetricsRoleID(c) || role.Role.Stage != "GA" || !slices.Equal(role.Role.IncludedPermissions, []string{"monitoring.timeSeries.create"}) {
		t.Fatal("role widened", role)
	}
	if binding.Role != "projects/"+c.Project()+"/roles/"+role.RoleID || !slices.Equal(binding.Members, []string{"serviceAccount:" + c.HostServiceAccount()}) {
		t.Fatal("binding not limited to the host identity", binding)
	}
	if HostMetricsRoleID(c) == HostReadRoleID(c) {
		t.Fatal("metrics role reuses the conditional observer role")
	}
	// Without protected storage there are no health metrics to publish.
	unprotected, request := backupStoragePlanFixture(t, func(pbm map[string]any) {
		pbm["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 30
	})
	if _, err := unprotected.HostMetricsRequests(request.Now); err == nil {
		t.Fatal("metrics grant reviewed without protected storage")
	}
}
