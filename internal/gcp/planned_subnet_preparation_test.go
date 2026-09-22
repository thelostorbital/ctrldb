// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func plannedSubnetFixture(t *testing.T) (provision.Plan, networkSubmission, time.Time) {
	t.Helper()
	c, _, request, _ := publicBootSourceClient(t)
	source, err := c.ObservePublicBootSource(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	plan := plannedSourceFixture(t, source)
	requests, err := plan.NetworkRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	target, raw, start, end := networkSubmissionFixture(t, "DONE")
	target.Body = bytes.Clone(requests[0].Body)
	var body provisionedNetworkBody
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("fixture")
	}
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("fixture")
	}
	start = start.Add(4 * time.Second)
	end = end.Add(4 * time.Second)
	op["targetLink"] = "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global/networks/" + body.Name
	op["insertTime"] = start.Add(time.Second)
	op["endTime"] = end.Add(-time.Second)
	raw, err = json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := parseNetworkSubmission(raw, target, start, end)
	if err != nil {
		t.Fatal(err)
	}
	return plan, parent, end
}

func TestPlannedSubnetTargetUsesReviewedBodyAndOriginalParent(t *testing.T) {
	plan, parent, at := plannedSubnetFixture(t)
	uuid := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	for _, id := range []string{"subnet", "restore-subnet"} {
		target, until, err := subnetTargetFromPlan(plan, id, parent, uuid, at)
		if err != nil || target.NetworkID != parent.networkID || target.RequestID != uuid || !target.valid() {
			t.Fatal("binding", err)
		}
		review, _ := plan.Review(at)
		if !until.Equal(review.ExpiresAt) {
			t.Fatal("expiry changed")
		}
		requests, _ := plan.NetworkRequests(at)
		for _, r := range requests {
			if r.ResourceID == id && (!bytes.Equal(target.Body, r.Body) || target.Region != r.Region || target.Project != r.Project || target.Account != review.Account) {
				t.Fatal("review changed")
			}
		}
		target.Body[0] = '!'
		next, _, err := subnetTargetFromPlan(plan, id, parent, uuid, at)
		if err != nil || !next.valid() {
			t.Fatal("mutable plan bytes")
		}
	}
}

func TestPlannedSubnetTargetRejectsForeignOrCorruptLineage(t *testing.T) {
	plan, parent, at := plannedSubnetFixture(t)
	uuid := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	for _, fault := range []string{"missing plan", "expired plan", "future receipt", "before plan", "wrong resource", "same uuid", "bad uuid", "parent ID", "operation ID", "operation name", "parent name", "body changed", "missing receipt", "receipt changed", "account changed", "project changed"} {
		t.Run(fault, func(t *testing.T) {
			p, s, now, id, request := plan, parent, at, "subnet", uuid
			switch fault {
			case "missing plan":
				p = provision.Plan{}
			case "expired plan":
				now = at.Add(24 * time.Hour)
			case "future receipt":
				now = at.Add(-time.Second)
			case "before plan":
				s.dispatchedAt = fixedClock().Add(-time.Second)
			case "wrong resource":
				id = "router"
			case "same uuid":
				request = s.target.RequestID
			case "bad uuid":
				request = "not-a-uuid"
			case "parent ID":
				s.networkID = "2999"
			case "operation ID":
				s.operationID = "3999"
			case "operation name":
				s.operationName = "foreign-operation"
			case "parent name":
				s.networkName = "foreign-network"
			case "body changed":
				s.target.Body = []byte(strings.Replace(string(s.target.Body), `"mtu":1460`, `"mtu":1500`, 1))
			case "missing receipt":
				s.response = nil
			case "receipt changed":
				s.response = []byte(strings.Replace(string(s.response), `"targetId":"2001"`, `"targetId":"2999"`, 1))
			case "account changed":
				s.target.Account = "other@example.invalid"
			case "project changed":
				s.target.Project = "foreign-project"
			}
			got, until, err := subnetTargetFromPlan(p, id, s, request, now)
			if err == nil || got.valid() || !until.IsZero() {
				t.Fatal("invalid lineage accepted")
			}
		})
	}
}

func TestPlannedSubnetPreparationRejectsInvalidBindingBeforeProviderReads(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	_, _, err := c.observePlannedSubnetPreparation(context.Background(), provision.Plan{}, "subnet", networkSubmission{}, nil, "invalid", fixedClock().Add(time.Second))
	if err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid plan dispatched")
	}
}

func TestPlannedSubnetRejectsReadableLegacyMetadataProfile(t *testing.T) {
	plan, parent, at := plannedSubnetFixture(t)
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	raw := plan.JSON()
	for _, r := range requests {
		if r.Collection != "subnetworks" {
			continue
		}
		var body provisionedSubnetBody
		if json.Unmarshal(r.Body, &body) != nil {
			t.Fatal("fixture")
		}
		body.Description = ""
		replacement, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.Replace(raw, r.Body, replacement, 1)
	}
	field := `"documentSha256":"` + review.DocumentSHA256 + `"`
	if !bytes.Contains(raw, []byte(field)) {
		t.Fatal("hash fixture")
	}
	raw = bytes.Replace(raw, []byte(field), []byte(`"documentSha256":""`), 1)
	digest := sha256.Sum256(raw)
	raw = bytes.Replace(raw, []byte(`"documentSha256":""`), []byte(`"documentSha256":"`+hex.EncodeToString(digest[:])+`"`), 1)
	legacy, err := provision.Parse(raw)
	if err != nil {
		t.Fatal("legacy readability", err)
	}
	for _, id := range []string{"subnet", "restore-subnet"} {
		if _, _, err := subnetTargetFromPlan(legacy, id, parent, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", at); err == nil {
			t.Fatal("unreviewed metadata admitted")
		}
	}
}
