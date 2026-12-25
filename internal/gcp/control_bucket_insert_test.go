// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func controlBucketInsertTargetFixture(t *testing.T) sdkControlBucketInsertTarget {
	t.Helper()
	_, _, a, _, _ := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.ControlBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	return sdkControlBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: request.Body}
}
func TestControlBucketInsertRejectsExpandedOrUnsafeRequests(t *testing.T) {
	good := controlBucketInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("reviewed request refused")
	}
	for _, fault := range []string{"account", "project", "name", "location", "class", "public", "uniform", "versioning", "soft delete", "review label", "managed label", "extra label", "retention", "unknown", "duplicate", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			v := good
			var b provisionedControlBucketBody
			if json.Unmarshal(v.Body, &b) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "account":
				v.Account = ""
			case "project":
				v.Project = "../foreign"
			case "name":
				b.Name = "../foreign"
			case "location":
				b.Location = "global"
			case "class":
				b.StorageClass = "ARCHIVE"
			case "public":
				b.IAMConfiguration.PublicAccessPrevention = "inherited"
			case "uniform":
				b.IAMConfiguration.UniformBucketLevelAccess.Enabled = false
			case "versioning":
				b.Versioning.Enabled = false
			case "soft delete":
				b.SoftDeletePolicy.RetentionDurationSeconds = "0"
			case "review label":
				b.Labels["ctrldb-review"] = "unrelated"
			case "managed label":
				b.Labels["managed-by"] = "foreign"
			case "extra label":
				b.Labels["extra"] = "unreviewed"
			}
			v.Body, _ = json.Marshal(b)
			switch fault {
			case "retention":
				v.Body = append(v.Body[:len(v.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			case "unknown":
				v.Body = append(v.Body[:len(v.Body)-1], []byte(`,"unexpected":true}`)...)
			case "duplicate":
				v.Body = append([]byte(`{"name":"other",`), v.Body[1:]...)
			case "null":
				v.Body = []byte(`null`)
			case "trailing":
				v.Body = append(v.Body, '\n')
			}
			if v.valid() {
				t.Fatal("unsafe insert accepted")
			}
		})
	}
}
