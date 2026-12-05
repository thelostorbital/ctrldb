// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func instanceInsertTargetFixture(t *testing.T) sdkInstanceInsertTarget {
	t.Helper()
	plan, _, _ := plannedCostFixture(t)
	var wire struct {
		InstanceRequest *provision.InstanceCreationRequest `json:"instanceRequest"`
	}
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.InstanceRequest == nil {
		t.Fatal("reviewed VM request unavailable")
	}
	r := wire.InstanceRequest
	return sdkInstanceInsertTarget{Account: "operator@example.invalid", Project: r.Project, Zone: r.Zone,
		RequestID: "11111111-2222-4333-8444-555555555555", Body: r.Body}
}

func TestInstanceInsertTargetRefusesUnsafeBody(t *testing.T) {
	good := instanceInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("reviewed private VM body rejected")
	}
	for name, change := range map[string]func(*sdkInstanceInsertTarget){
		"account": func(v *sdkInstanceInsertTarget) { v.Account = "" },
		"project": func(v *sdkInstanceInsertTarget) { v.Project = "foreign-project" },
		"zone":    func(v *sdkInstanceInsertTarget) { v.Zone = "us-east1-b" },
		"request": func(v *sdkInstanceInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		"public ip": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"accessConfigs":[]`), []byte(`"accessConfigs":[{"type":"ONE_TO_ONE_NAT"}]`), 1)
		},
		"unprotected": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"deletionProtection":true`), []byte(`"deletionProtection":false`), 1)
		},
		"unknown field": func(v *sdkInstanceInsertTarget) {
			v.Body = bytes.Replace(v.Body, []byte(`"name":`), []byte(`"credentials":"SYNTHETIC_SECRET","name":`), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			if bad.valid() {
				t.Fatal("unsafe instance request accepted")
			}
		})
	}
}

func TestInstanceInsertNumericAttachmentsAreCompleteAndDistinct(t *testing.T) {
	good := instanceInsertTargetFixture(t)
	good.NetworkID, good.SubnetID, good.BootDiskID, good.DataDiskID = "1001", "2001", "7101", "7102"
	if !good.valid() {
		t.Fatal("original numeric attachment set rejected")
	}
	for _, change := range []func(*sdkInstanceInsertTarget){
		func(v *sdkInstanceInsertTarget) { v.NetworkID = "" }, func(v *sdkInstanceInsertTarget) { v.SubnetID = "named-subnet" }, func(v *sdkInstanceInsertTarget) { v.BootDiskID = "07101" }, func(v *sdkInstanceInsertTarget) { v.DataDiskID = v.BootDiskID },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("partial or ambiguous attachment accepted")
		}
	}
}
