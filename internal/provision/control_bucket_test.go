// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestControlBucketRequestBindsInitialProtectionToReview(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(p.JSON())
	if err != nil {
		t.Fatal(err)
	}
	req, err := parsed.ControlBucketRequest(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	var b controlBucketInsertBody
	if json.Unmarshal(req.Body, &b) != nil || req.ResourceID != "control" || req.Project != r.Configuration.Project() || req.Location != r.Configuration.Region() || b.Location != req.Location || b.StorageClass != "STANDARD" || !b.Versioning.Enabled || !b.IAMConfiguration.UniformBucketLevelAccess.Enabled || b.IAMConfiguration.PublicAccessPrevention != "enforced" || b.SoftDeletePolicy.RetentionDurationSeconds != "2592000" || len(b.Labels["ctrldb-review"]) != 40 {
		t.Fatal("unreviewed profile")
	}
	review, err := parsed.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, resource := range review.Resources {
		if resource.ID == "control" {
			matched = resource.Name == b.Name && resource.Project == req.Project && resource.Location == req.Location
		}
	}
	if !matched || review.ApprovalReady || len(review.Blockers) == 0 {
		t.Fatal("identity/readiness changed")
	}
	req.Body[0] = '!'
	again, err := parsed.ControlBucketRequest(r.Now)
	if err != nil || again.Body[0] == '!' {
		t.Fatal("mutable request")
	}
	if _, err := parsed.ControlBucketRequest(review.ExpiresAt); err == nil {
		t.Fatal("expired request")
	}
	if _, err := parsed.ControlBucketRequest(r.Now.Add(-time.Second)); err == nil {
		t.Fatal("future request")
	}
	if _, err := (Plan{}).ControlBucketRequest(r.Now); err == nil {
		t.Fatal("zero request")
	}
}

func TestControlBucketRequestRejectsRehashedChangesAndPreservesOlderPlans(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"project", "location", "resource", "name", "public", "uniform", "versioning", "soft delete", "class", "label", "lifecycle", "retention"} {
		t.Run(fault, func(t *testing.T) {
			var w planWire
			if json.Unmarshal(p.JSON(), &w) != nil {
				t.Fatal("fixture")
			}
			request := w.ControlBucketRequest
			var b controlBucketInsertBody
			if json.Unmarshal(request.Body, &b) != nil {
				t.Fatal("body")
			}
			switch fault {
			case "project":
				request.Project = "foreign-project"
			case "location":
				request.Location = "europe-west1"
			case "resource":
				request.ResourceID = "audit"
			case "name":
				b.Name = "foreign-bucket"
			case "public":
				b.IAMConfiguration.PublicAccessPrevention = "inherited"
			case "uniform":
				b.IAMConfiguration.UniformBucketLevelAccess.Enabled = false
			case "versioning":
				b.Versioning.Enabled = false
			case "soft delete":
				b.SoftDeletePolicy.RetentionDurationSeconds = "604800"
			case "class":
				b.StorageClass = "ARCHIVE"
			case "label":
				b.Labels["ctrldb-review"] = "unrelated"
			}
			request.Body, _ = json.Marshal(b)
			if fault == "lifecycle" {
				request.Body = append(request.Body[:len(request.Body)-1], []byte(`,"lifecycle":{"rule":[]}}`)...)
			}
			if fault == "retention" {
				request.Body = append(request.Body[:len(request.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			}
			if _, err := Parse(rehashNetworkPlan(t, w)); err == nil {
				t.Fatal("rehashed change accepted")
			}
		})
	}
	var w planWire
	if json.Unmarshal(p.JSON(), &w) != nil {
		t.Fatal("fixture")
	}
	w.ControlBucketRequest = nil
	old := rehashNetworkPlan(t, w)
	parsed, err := Parse(old)
	if err != nil || !bytes.Equal(parsed.JSON(), old) {
		t.Fatal("old plan changed", err)
	}
	if _, err := parsed.ControlBucketRequest(r.Now); err == nil {
		t.Fatal("old plan gained creation settings")
	}
}
