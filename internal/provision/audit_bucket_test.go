// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestAuditBucketRequestSeparatesCreationFromIrreversibleRetention(t *testing.T) {
	r, _ := requestFixture(t)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(plan.JSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := parsed.AuditBucketRequest(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	var body controlBucketInsertBody
	if json.Unmarshal(request.Body, &body) != nil || request.ResourceID != "audit" || request.Project != r.Configuration.Project() || request.Location != r.Configuration.Region() || body.Location != request.Location || body.StorageClass != "STANDARD" || !body.Versioning.Enabled || !body.IAMConfiguration.UniformBucketLevelAccess.Enabled || body.IAMConfiguration.PublicAccessPrevention != "enforced" || body.SoftDeletePolicy.RetentionDurationSeconds != "0" || len(body.Labels["ctrldb-review"]) != 40 {
		t.Fatal("incorrect audit creation profile")
	}
	var wire map[string]json.RawMessage
	if json.Unmarshal(request.Body, &wire) != nil || wire["retentionPolicy"] != nil || wire["lifecycle"] != nil {
		t.Fatal("irreversible/retention actions included in initial insert")
	}
	if request.RetentionAfterOwnership != (AuditRetentionReview{RetentionSeconds: 31536000, Lock: true, ArchiveAfterDays: 365}) {
		t.Fatal("missing explicit post-ownership policy")
	}
	review, err := parsed.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, resource := range review.Resources {
		if resource.ID == "audit" {
			matched = resource.Name == body.Name && resource.Project == request.Project && resource.Location == request.Location
		}
	}
	if !matched || review.ApprovalReady || len(review.Blockers) == 0 {
		t.Fatal("target or execution readiness changed")
	}
	controlRequest, err := parsed.ControlBucketRequest(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	var controlBody controlBucketInsertBody
	if json.Unmarshal(controlRequest.Body, &controlBody) != nil || controlBody.Name == body.Name || controlBody.SoftDeletePolicy.RetentionDurationSeconds != "2592000" {
		t.Fatal("control profile changed")
	}
	request.Body[0] = '!'
	request.RetentionAfterOwnership.RetentionSeconds = 1
	again, err := parsed.AuditBucketRequest(r.Now)
	if err != nil || again.Body[0] == '!' || again.RetentionAfterOwnership.RetentionSeconds != 31536000 {
		t.Fatal("request aliases saved review")
	}
	for _, at := range []time.Time{r.Now.Add(-time.Second), review.ExpiresAt} {
		if _, err := parsed.AuditBucketRequest(at); err == nil {
			t.Fatal("out-of-window request")
		}
	}
	if _, err := (Plan{}).AuditBucketRequest(r.Now); err == nil {
		t.Fatal("zero plan")
	}
}

func TestAuditBucketReviewRejectsRehashedProtectionChanges(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"project", "region", "resource", "name", "uniform", "public", "versioning", "soft delete", "storage class", "labels", "insert retention", "insert lifecycle", "short retention", "unlocked retention", "early archive", "deletion lifecycle", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			var w planWire
			if json.Unmarshal(p.JSON(), &w) != nil {
				t.Fatal("fixture")
			}
			request := w.AuditBucketRequest
			var body controlBucketInsertBody
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("body")
			}
			switch fault {
			case "project":
				request.Project = "foreign-project"
			case "region":
				request.Location = "europe-west1"
			case "resource":
				request.ResourceID = "control"
			case "name":
				body.Name = "foreign-bucket"
			case "uniform":
				body.IAMConfiguration.UniformBucketLevelAccess.Enabled = false
			case "public":
				body.IAMConfiguration.PublicAccessPrevention = "inherited"
			case "versioning":
				body.Versioning.Enabled = false
			case "soft delete":
				body.SoftDeletePolicy.RetentionDurationSeconds = "604800"
			case "storage class":
				body.StorageClass = "ARCHIVE"
			case "labels":
				body.Labels["ctrldb-review"] = "unrelated"
			case "short retention":
				request.RetentionAfterOwnership.RetentionSeconds--
			case "unlocked retention":
				request.RetentionAfterOwnership.Lock = false
			case "early archive":
				request.RetentionAfterOwnership.ArchiveAfterDays--
			case "deletion lifecycle":
				request.RetentionAfterOwnership.DeleteLifecycle = true
			}
			request.Body, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "insert retention":
				request.Body = append(request.Body[:len(request.Body)-1], []byte(`,"retentionPolicy":{"retentionPeriod":"31536000"}}`)...)
			case "insert lifecycle":
				request.Body = append(request.Body[:len(request.Body)-1], []byte(`,"lifecycle":{"rule":[]}}`)...)
			case "unknown":
				request.Body = append(request.Body[:len(request.Body)-1], []byte(`,"unknown":true}`)...)
			case "duplicate":
				request.Body = append([]byte(`{"name":"foreign-bucket",`), request.Body[1:]...)
			}
			if _, err := Parse(rehashNetworkPlan(t, w)); err == nil {
				t.Fatal("rehashed audit settings accepted")
			}
		})
	}
}

func TestOlderPlansDoNotGainAuditCreationOrRetentionSettings(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var w planWire
	if json.Unmarshal(p.JSON(), &w) != nil {
		t.Fatal("fixture")
	}
	w.AuditBucketRequest = nil
	old := rehashNetworkPlan(t, w)
	parsed, err := Parse(old)
	if err != nil || !bytes.Equal(parsed.JSON(), old) {
		t.Fatal("old plan changed", err)
	}
	if _, err := parsed.AuditBucketRequest(r.Now); err == nil {
		t.Fatal("old plan gained audit settings")
	}
	if _, err := parsed.ControlBucketRequest(r.Now); err != nil {
		t.Fatal("existing control settings lost", err)
	}
}
