// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

func TestComputePermissionReviewScopes(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err = json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	c := r.Configuration
	project := PermissionTarget{"compute.disks.create", "project", c.Project(), "global", c.Project(), "project"}
	selector, err := BootImageRequest(c, r.Account)
	if err != nil {
		t.Fatal(err)
	}
	expectedDisks := [][]PermissionTarget{
		{project, {"compute.disks.setLabels", "boot-disk", c.Project(), c.Zone(), c.Instance() + "-boot", "disk"}, {"compute.images.useReadOnly", "boot-image", selector.ImageProject, "global", "example-image-v1", "image"}},
		{project, {"compute.disks.setLabels", "data-disk", c.Project(), c.Zone(), c.DataDisk(), "disk"}},
	}
	if len(wire.DiskRequests) != 2 || wire.InstanceRequest == nil || wire.MutationReady {
		t.Fatal("missing review or unexpected authority")
	}
	for i, disk := range wire.DiskRequests {
		if !reflect.DeepEqual(disk.CreationPermissions, expectedDisks[i]) {
			t.Fatalf("disk permission scope: %#v", disk.CreationPermissions)
		}
	}
	expected := []PermissionTarget{
		{"compute.instances.create", "project", c.Project(), "global", c.Project(), "project"},
		{"compute.instances.setMetadata", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.instances.setTags", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.instances.setLabels", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.instances.setServiceAccount", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.instances.setDeletionProtection", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.disks.use", "boot-disk", c.Project(), c.Zone(), c.Instance() + "-boot", "disk"},
		{"compute.disks.use", "data-disk", c.Project(), c.Zone(), c.DataDisk(), "disk"},
		{"compute.addresses.useInternal", "address", c.Project(), c.Region(), c.AddressName(), "address"},
		{"compute.subnetworks.use", "subnet", c.Project(), c.Region(), c.Subnet(), "subnetwork"},
		{"iam.serviceAccounts.actAs", "host-identity", c.Project(), "global", c.HostServiceAccount(), "serviceAccount"},
	}
	if !reflect.DeepEqual(wire.InstanceRequest.CreationPermissions, expected) {
		t.Fatalf("VM permission scope: %#v", wire.InstanceRequest.CreationPermissions)
	}
	if _, err = Parse(plan.JSON()); err != nil {
		t.Fatal(err)
	}
}

func TestComputePermissionReviewRejectsRehashedTampering(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*planWire){
		"legacy project metadata context": func(w *planWire) {
			w.InstanceRequest.CreationPermissions[1] = projectComputePermission(r.Configuration, "compute.instances.setMetadata")
		},
		"missing labels":            func(w *planWire) { w.DiskRequests[1].CreationPermissions = w.DiskRequests[1].CreationPermissions[:1] },
		"foreign image":             func(w *planWire) { w.DiskRequests[0].CreationPermissions[2].Project = "foreign-example" },
		"external address":          func(w *planWire) { w.InstanceRequest.CreationPermissions[8].Permission = "compute.addresses.use" },
		"project substitutes child": func(w *planWire) { w.InstanceRequest.CreationPermissions[9].Kind = "project" },
		"missing protection": func(w *planWire) {
			p := w.InstanceRequest.CreationPermissions
			w.InstanceRequest.CreationPermissions = append(p[:5], p[6:]...)
		},
		"foreign identity": func(w *planWire) { w.InstanceRequest.CreationPermissions[10].Name = "foreign@example.invalid" },
		"reordered":        func(w *planWire) { p := w.InstanceRequest.CreationPermissions; p[0], p[1] = p[1], p[0] },
		"duplicate": func(w *planWire) {
			p := w.InstanceRequest.CreationPermissions
			w.InstanceRequest.CreationPermissions = append(p, p[0])
		},
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			var wire planWire
			if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
				t.Fatal(err)
			}
			alter(&wire)
			wire.DocumentSHA256 = ""
			raw, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			wire.DocumentSHA256 = hex.EncodeToString(digest[:])
			raw, err = json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = Parse(raw); err == nil {
				t.Fatal("changed permission review accepted")
			}
		})
	}
}

func TestDiskPermissionReviewRejectsInvalidPrerequisites(t *testing.T) {
	r, _ := requestFixture(t)
	for _, tc := range []struct {
		id    string
		image *DiskImageExpectation
	}{
		{"foreign", nil}, {"boot-disk", nil}, {"data-disk", &DiskImageExpectation{}},
		{"boot-disk", &DiskImageExpectation{Source: "projects/example/global/images/"}},
		{"boot-disk", &DiskImageExpectation{Source: "projects/example/global/snapshots/example"}},
	} {
		if got := diskCreationPermissions(r.Configuration, tc.id, tc.image); len(got) != 0 {
			t.Fatal("invalid permission prerequisites accepted")
		}
	}
}
