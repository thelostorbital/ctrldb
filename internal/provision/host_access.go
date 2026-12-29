// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// HostReadRoleID names the deployment's scoped resource observer role.
// It grants no access until the separately reviewed conditional binding exists.
func HostReadRoleID(c config.ProvisioningConfiguration) string {
	return "ctrldbHostRead_" + strings.ReplaceAll(strings.SplitN(c.HostServiceAccount(), "@", 2)[0], "-", "_")
}

type HostReadRoleBody struct {
	RoleID string `json:"roleId"`
	Role   struct {
		Title               string   `json:"title"`
		Description         string   `json:"description"`
		IncludedPermissions []string `json:"includedPermissions"`
		Stage               string   `json:"stage"`
	} `json:"role"`
}

type HostReadBindingBody struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Expression  string `json:"expression"`
	} `json:"condition"`
}

// BootstrapObjectBody is the reviewed upload of the pinned ctrldb-bootstrap
// executable the VM fetches at first boot. The executable bytes come from the
// operator's release artifacts at apply and must hash to SHA256.
type BootstrapObjectBody struct {
	Bucket      string `json:"bucket"`
	Object      string `json:"object"`
	SHA256      string `json:"sha256"`
	ContentType string `json:"contentType"`
}

func renderHostAccessRequests(c config.ProvisioningConfiguration, marker, bootstrapSHA256 string) ([]ResourceCreationRequest, error) {
	if c.Revision() == "" || marker == "" || !announcementSHA.MatchString(bootstrapSHA256) {
		return nil, rejected("host access ownership missing")
	}
	object := BootstrapObjectBody{Bucket: c.ControlBucket(), Object: BootstrapObjectName(bootstrapSHA256), SHA256: bootstrapSHA256, ContentType: "application/octet-stream"}
	role := HostReadRoleBody{RoleID: HostReadRoleID(c)}
	role.Role.Title, role.Role.Description, role.Role.Stage = "CtrlDB host resource observer", marker, "GA"
	role.Role.IncludedPermissions = []string{"compute.disks.get", "compute.instances.get", "storage.buckets.get", "storage.objects.get"}
	binding := HostReadBindingBody{Role: "projects/" + c.Project() + "/roles/" + role.RoleID, Members: []string{"serviceAccount:" + c.HostServiceAccount()}}
	binding.Condition.Title, binding.Condition.Description = "ctrldb-host-resource-observer", marker
	base := "projects/" + c.Project() + "/zones/" + c.Zone()
	binding.Condition.Expression = "resource.service == 'compute.googleapis.com' && ((resource.type == 'compute.googleapis.com/Instance' && resource.name == '" + base + "/instances/" + c.Instance() + "') || (resource.type == 'compute.googleapis.com/Disk' && resource.name in ['" + base + "/disks/" + c.Instance() + "-boot', '" + base + "/disks/" + c.DataDisk() + "']))"
	bucket := "projects/_/buckets/" + c.ControlBucket()
	binding.Condition.Expression = "(" + binding.Condition.Expression + ") || (resource.service == 'storage.googleapis.com' && ((resource.type == 'storage.googleapis.com/Bucket' && resource.name == '" + bucket + "') || (resource.type == 'storage.googleapis.com/Object' && resource.name in ['" + bucket + "/objects/locks/" + c.Environment() + ".json', '" + bucket + "/objects/" + object.Object + "'])))"
	o, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	a, err := json.Marshal(role)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(binding)
	if err != nil {
		return nil, err
	}
	return []ResourceCreationRequest{
		{ResourceID: "bootstrap-object", Collection: "objects", Project: c.Project(), DependsOn: []string{"instance"}, Body: o},
		{ResourceID: "host-read-role", Collection: "roles", Project: c.Project(), DependsOn: []string{"bootstrap-object", "instance", "host-identity"}, IndirectResources: []string{"Google-managed deleted-role metadata"}, Body: a},
		{ResourceID: "host-read-binding", Collection: "projectIamPolicy", Project: c.Project(), DependsOn: []string{"host-read-role", "instance", "boot-disk", "data-disk", "host-identity"}, Body: b},
	}, nil
}

// HostAccessRequests returns only grants included in the reviewed document.
// Existing roles/bindings are never adopted as creation or cleanup evidence.
func (p Plan) HostAccessRequests(at time.Time) ([]ResourceCreationRequest, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return nil, rejected("host access review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || len(w.HostAccessRequests) != 3 {
		return nil, rejected("host access review missing; regenerate the plan")
	}
	return w.HostAccessRequests, nil
}
