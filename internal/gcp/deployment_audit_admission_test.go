// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func auditAdmissionFixture(t *testing.T, fault string) (*ReadClient, string, control.DeploymentApproval) {
	t.Helper()
	c, sdk, a, _, _ := deploymentControlAccessFixture(t)
	c.evidenceTTL = 2 * time.Minute
	request, target, err := auditCreationTarget(a, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var b provisionedControlBucketBody
	if json.Unmarshal(request.Body, &b) != nil {
		t.Fatal("body")
	}
	absence := strings.Replace(bucketNameEmptyFixture, "example-audit", b.Name, 1)
	if fault == "occupied" {
		absence = strings.Replace(absence, `"live":[]`, `"live":[{}]`, 1)
	}
	if fault == "soft occupied" {
		absence = strings.Replace(absence, `"softDeleted":[]`, `"softDeleted":[{}]`, 1)
	}
	body := "#!/bin/sh\ncase \"$4\" in *BucketNameInventoryV1*) printf '%s' '" + absence + "'; exit 0;; esac\ncase \"$6\" in\n"
	decisions := map[string]string{}
	defer registerProjectIAMDecisions(t, sdk, decisions)
	for _, permission := range []string{"storage.buckets.create", "storage.buckets.list", "serviceusage.services.use"} {
		raw := projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
		if fault == permission {
			raw = projectIAMResult("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
		}
		if fault == "unknown boundary" {
			raw = projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO")
		}
		if fault == "conditional" {
			raw = projectIAMResult("UNKNOWN_CONDITIONAL", "UNKNOWN_CONDITIONAL", "NOT_DENIED", "ALLOWED")
		}
		raw = strings.Replace(raw, "compute.networks.create", permission, 1)
		decisions[permission] = raw
		body += "*" + permission + "*) printf '%s' '" + raw + "';;\n"
	}
	body += "*) exit 9;; esac\n"
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	apis := `[{"config":{"name":"storage.googleapis.com"},"state":"ENABLED"},{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`
	switch fault {
	case "api missing":
		apis = `[]`
	case "api drift":
		scriptResponseSequence(t, sdk, "services_list", apis, `[]`)
	}
	if fault != "api drift" {
		scriptResponse(t, sdk, "services_list", apis, 0)
	}
	if target.Account != a.Scope().Account {
		t.Fatal("account")
	}
	return c, sdk, a
}

func TestAuditCreationPrerequisitesBindApprovedRequestAndEvidence(t *testing.T) {
	c, sdk, a := auditAdmissionFixture(t, "")
	got, err := c.observeAuditCreationPrerequisites(context.Background(), a)
	if err != nil || !got.freshFor(a, fixedClock()) {
		t.Fatal("prerequisites unavailable", err)
	}
	if got.projectNumber != "123456789" || got.request.ResourceID != "audit" || !got.validUntil.Equal(fixedClock().Add(c.evidenceTTL)) {
		t.Fatal("scope or expiry")
	}
	if got.freshFor(control.DeploymentApproval{}, fixedClock()) || got.freshFor(a, got.validUntil) || got.freshFor(a, fixedClock().Add(-time.Second)) {
		t.Fatal("unbound evidence")
	}
	var w struct {
		ProjectPermissions []json.RawMessage
		Absence            json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &w) != nil || len(w.ProjectPermissions) != 3 || !json.Valid(w.Absence) {
		t.Fatal("missing provider evidence")
	}
	b := got.JSON()
	b[0] = '!'
	if !json.Valid(got.JSON()) {
		t.Fatal("aliased evidence")
	}
	for _, call := range commandLog(t, sdk) {
		for _, forbidden := range []string{" enable ", " create ", " update ", " delete ", "add-iam-policy-binding"} {
			if strings.Contains(call, forbidden) {
				t.Fatal("mutation during read", call)
			}
		}
	}
}

func TestAuditCreationPrerequisitesRefuseMissingPermissionsAndResources(t *testing.T) {
	for _, fault := range []string{"storage.buckets.create", "storage.buckets.list", "serviceusage.services.use", "unknown boundary", "conditional", "api missing", "api drift", "occupied", "soft occupied"} {
		t.Run(fault, func(t *testing.T) {
			c, _, a := auditAdmissionFixture(t, fault)
			got, err := c.observeAuditCreationPrerequisites(context.Background(), a)
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe prerequisites admitted", fault)
			}
		})
	}
}

func TestAuditCreationPrerequisitesRefuseInvalidApprovalCancellationAndTime(t *testing.T) {
	for _, fault := range []string{"invalid", "expired", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a := auditAdmissionFixture(t, "")
			before := len(commandLog(t, sdk))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "invalid":
				a = control.DeploymentApproval{}
			case "expired":
				c.clock = func() time.Time { return a.ValidUntil() }
			case "canceled":
				cancel()
			case "rollback":
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			got, err := c.observeAuditCreationPrerequisites(ctx, a)
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("invalid admission")
			}
			if fault != "rollback" && len(commandLog(t, sdk)) != before {
				t.Fatalf("%s reached provider", fault)
			}
		})
	}
}

func TestControlCreationPrerequisitesUseExactReviewedControlName(t *testing.T) {
	for _, fault := range []string{"none", "occupied", "storage.buckets.create"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a := auditAdmissionFixture(t, fault)
			if _, err := discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest()); err != nil {
				t.Fatal(err)
			}
			plan, err := provision.Parse(a.PlanJSON())
			if err != nil {
				t.Fatal(err)
			}
			audit, err := plan.AuditBucketRequest(fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			request, err := plan.ControlBucketRequest(fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var auditBody, controlBody provisionedControlBucketBody
			if json.Unmarshal(audit.Body, &auditBody) != nil || json.Unmarshal(request.Body, &controlBody) != nil {
				t.Fatal("requests")
			}
			fixture := scriptedInterpreter(t, sdk)
			script, err := os.ReadFile(fixture)
			if err != nil {
				t.Fatal(err)
			}
			script = []byte(strings.ReplaceAll(string(script), auditBody.Name, controlBody.Name))
			if err := os.WriteFile(fixture, script, 0700); err != nil {
				t.Fatal(err)
			}
			got, err := c.observeBucketCreationPrerequisites(context.Background(), a, "control")
			if fault == "none" {
				if err != nil || got.request.ResourceID != "control" || string(got.request.Body) != string(request.Body) || !got.freshFor(a, fixedClock()) {
					t.Fatal("wrong control prerequisites", err)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe prerequisites accepted")
			}
			before := len(commandLog(t, sdk))
			if _, err := c.observeBucketCreationPrerequisites(context.Background(), a, "backup"); err == nil || len(commandLog(t, sdk)) != before {
				t.Fatal("unreviewed initial bucket reached provider")
			}
		})
	}
}
