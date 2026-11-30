// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func auditBucketInsertTargetFixture(t *testing.T) sdkAuditBucketInsertTarget {
	t.Helper()
	_, _, approval, _, _ := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.AuditBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	return sdkAuditBucketInsertTarget{Account: approval.Scope().Account, Project: request.Project, Body: request.Body}
}

func TestAuditBucketInsertRejectsUnreviewedSettings(t *testing.T) {
	good := auditBucketInsertTargetFixture(t)
	if !good.valid() || sdkControlBucketInsertTarget(good).valid() {
		t.Fatal("audit/control profiles conflated")
	}
	controlTarget := controlBucketInsertTargetFixture(t)
	if sdkAuditBucketInsertTarget(controlTarget).valid() {
		t.Fatal("control profile admitted for audit")
	}
	for _, fault := range []string{"account", "project", "name", "location", "class", "public", "uniform", "versioning", "soft delete", "labels", "retention", "lifecycle", "unknown", "duplicate", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			target := good
			var b provisionedControlBucketBody
			if json.Unmarshal(target.Body, &b) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "account":
				target.Account = ""
			case "project":
				target.Project = "../foreign"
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
				b.SoftDeletePolicy.RetentionDurationSeconds = "2592000"
			case "labels":
				b.Labels["extra"] = "unreviewed"
			}
			target.Body, _ = json.Marshal(b)
			switch fault {
			case "retention":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			case "lifecycle":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"lifecycle":{"rule":[]}}`)...)
			case "unknown":
				target.Body = append(target.Body[:len(target.Body)-1], []byte(`,"unexpected":true}`)...)
			case "duplicate":
				target.Body = append([]byte(`{"name":"other",`), target.Body[1:]...)
			case "null":
				target.Body = []byte(`null`)
			case "trailing":
				target.Body = append(target.Body, '\n')
			}
			if target.valid() {
				t.Fatal("unsafe initial audit request accepted")
			}
		})
	}
}
