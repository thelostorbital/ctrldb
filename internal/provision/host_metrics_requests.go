// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// HostMetricsRoleID names the deployment's single-permission metric writer.
func HostMetricsRoleID(c config.ProvisioningConfiguration) string {
	return "ctrldbHostMetrics_" + strings.ReplaceAll(strings.SplitN(c.HostServiceAccount(), "@", 2)[0], "-", "_")
}

// HostMetricsBindingBody grants the new custom role to the host identity on
// the project. Cloud Monitoring writes are project-scoped, so the binding has
// no resource condition; the role carries only monitoring.timeSeries.create.
type HostMetricsBindingBody struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

func renderHostMetricsRequests(c config.ProvisioningConfiguration, marker string) ([]ResourceCreationRequest, error) {
	if c.Revision() == "" || marker == "" {
		return nil, rejected("host metrics ownership missing")
	}
	role := HostReadRoleBody{RoleID: HostMetricsRoleID(c)}
	role.Role.Title, role.Role.Description, role.Role.Stage = "CtrlDB host health metrics writer", marker, "GA"
	role.Role.IncludedPermissions = []string{"monitoring.timeSeries.create"}
	a, err := json.Marshal(role)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(HostMetricsBindingBody{Role: "projects/" + c.Project() + "/roles/" + role.RoleID, Members: []string{"serviceAccount:" + c.HostServiceAccount()}})
	if err != nil {
		return nil, err
	}
	return []ResourceCreationRequest{
		{ResourceID: "host-metrics-role", Collection: "roles", Project: c.Project(), DependsOn: []string{"host-identity"}, IndirectResources: []string{"Google-managed deleted-role metadata"}, Body: a},
		{ResourceID: "host-metrics-binding", Collection: "projectIamPolicy", Project: c.Project(), DependsOn: []string{"host-metrics-role", "host-identity"}, Body: b},
	}, nil
}

// HostMetricsRequests returns the reviewed metric-writer role and binding.
// Existing roles/bindings are never adopted as creation or cleanup evidence.
func (p Plan) HostMetricsRequests(at time.Time) ([]ResourceCreationRequest, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return nil, rejected("host metrics review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || len(w.HostMetricsRequests) != 2 {
		return nil, rejected("host metrics review missing; regenerate the plan")
	}
	return w.HostMetricsRequests, nil
}
