// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const plannedPermissionGrant = `{"overallAccessState":"CAN_ACCESS","allowPolicyExplanation":{"allowAccessState":"ALLOW_ACCESS_STATE_GRANTED"},"denyPolicyExplanation":{"denyAccessState":"DENY_ACCESS_STATE_NOT_DENIED"}}`
const plannedPermissionCommand = "policy-intelligence_troubleshoot-policy_iam___cloudresourcemanager.googleapis.com_projects_example-project"

func TestPlannedDiskPermissions(t *testing.T) {
	for _, fault := range []string{"boot", "data", "missing source", "missing absence", "wrong disk absence", "expired", "canceled", "denied", "unknown", "provider failure", "drift", "appeared", "boundary denied", "boundary unknown", "boundary missing", "boundary drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			observed, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, observed)
			source, err := c.RevalidatePlannedBootSource(context.Background(), plan)
			if err != nil {
				t.Fatal(err)
			}
			id := "boot-disk"
			if fault == "data" {
				id = "data-disk"
			}
			scriptResponse(t, sdk, "compute_disks_list", "[]", 0)
			absence, err := c.ObservePlannedDiskAbsence(context.Background(), plan, id)
			if err != nil {
				t.Fatal(err)
			}
			raw, code := plannedPermissionGrant, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "missing source":
				source = PlannedBootSource{}
			case "missing absence":
				absence = PlannedDiskAbsence{}
			case "wrong disk absence":
				absence.resourceID = "data-disk"
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(30 * time.Second) }
			case "canceled":
				cancel()
			case "denied":
				raw = strings.ReplaceAll(raw, "CAN_ACCESS", "CANNOT_ACCESS")
				raw = strings.ReplaceAll(raw, "ALLOW_ACCESS_STATE_GRANTED", "ALLOW_ACCESS_STATE_NOT_GRANTED")
			case "unknown":
				raw = strings.ReplaceAll(raw, "CAN_ACCESS", "UNKNOWN_INFO")
				raw = strings.ReplaceAll(raw, "ALLOW_ACCESS_STATE_GRANTED", "ALLOW_ACCESS_STATE_UNKNOWN_INFO")
			case "provider failure":
				raw = "SYNTHETIC_SECRET"
				code = 1
			case "appeared":
				req, _ := plan.DiskRequest(id, fixedClock())
				var body provisionedDiskBody
				_ = json.Unmarshal(req.Body, &body)
				link := "https://www.googleapis.com/compute/v1/projects/" + req.Project + "/zones/" + req.Zone
				scriptResponse(t, sdk, "compute_disks_list", `[{"name":"`+body.Name+`","zone":"`+link+`","selfLink":"`+link+`/disks/`+body.Name+`"}]`, 0)
			}
			if fault == "drift" {
				scriptResponseSequence(t, sdk, plannedPermissionCommand, raw, raw, raw, `{"overallAccessState":"CANNOT_ACCESS"}`)
			} else {
				scriptResponse(t, sdk, plannedPermissionCommand, raw, code)
			}
			projectRaw := strings.ReplaceAll(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", "compute.disks.create")
			switch fault {
			case "boundary denied":
				projectRaw = strings.ReplaceAll(projectIAMResult("CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED"), "compute.networks.create", "compute.disks.create")
			case "boundary unknown":
				projectRaw = strings.ReplaceAll(projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"), "compute.networks.create", "compute.disks.create")
			case "boundary missing":
				projectRaw = strings.ReplaceAll(projectRaw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + projectRaw + "'\n"
			if fault == "boundary drift" {
				unknown := strings.ReplaceAll(projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"), "compute.networks.create", "compute.disks.create")
				program = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/disk-pab-once\" ]; then printf '%s' '" + unknown + "'; else touch \"$CLOUDSDK_CONFIG/disk-pab-once\"; printf '%s' '" + projectRaw + "'; fi\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedDiskPermissions(ctx, plan, id, absence, source)
			if fault == "boot" || fault == "data" {
				if err != nil || !proof.FreshFor(plan, id, fixedClock()) {
					t.Fatal("valid permission proof refused", err)
				}
				if proof.FreshFor(plan, id, fixedClock().Add(30*time.Second)) || proof.FreshFor(provision.Plan{}, id, fixedClock()) || proof.FreshFor(plan, "foreign", fixedClock()) {
					t.Fatal("proof escaped scope")
				}
				var receipt struct{ ProjectCreation json.RawMessage }
				if err := json.Unmarshal(proof.JSON(), &receipt); err != nil || len(receipt.ProjectCreation) == 0 {
					t.Fatal("PAB evidence omitted", err)
				}
				weakened := proof
				weakened.creation = ProjectIAMObservation{}
				if weakened.FreshFor(plan, id, fixedClock()) {
					t.Fatal("proof without boundary evidence usable")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable proof")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe permissions accepted")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			calls := commandLog(t, sdk)[before:]
			if strings.HasPrefix(fault, "boundary ") {
				for _, call := range calls {
					if strings.Contains(call, "policy-intelligence troubleshoot-policy") {
						t.Fatal("legacy check ran after failed boundary prerequisite")
					}
				}
			}
			if fault == "missing source" || fault == "missing absence" || fault == "wrong disk absence" || fault == "expired" || fault == "canceled" {
				if len(calls) != 0 {
					t.Fatal("invalid prerequisite dispatched")
				}
			}
			if fault == "boot" || fault == "data" {
				count := 0
				req, _ := plan.DiskRequest(id, fixedClock())
				var body provisionedDiskBody
				_ = json.Unmarshal(req.Body, &body)
				for _, call := range calls {
					if strings.Contains(call, "--permission=compute.disks.setLabels") {
						count++
						if !strings.Contains(call, "iam //cloudresourcemanager.googleapis.com/projects/example-project") || !strings.Contains(call, "--resource-name=projects/example-project/zones/"+req.Zone+"/disks/"+body.Name) || !strings.Contains(call, "--resource-type=compute.googleapis.com/Disk") || !strings.Contains(call, "--account=operator@example.invalid") {
							t.Fatal("future child context lost")
						}
					}
				}
				if count != 2 {
					t.Fatal("missing repeated label evaluation")
				}
			}
		})
	}
}
func TestPlannedDiskPermissionProfileRejectsResourceTags(t *testing.T) {
	request, _, _ := provisionedDiskFixture(t)
	request.Body = []byte(strings.Replace(string(request.Body), `"labels":`, `"resourceTags":{"123/env":"prod"},"labels":`, 1))
	if _, err := plannedDiskPermissionProbes("operator@example.invalid", request); err == nil {
		t.Fatal("direct tags admitted into inherited permission profile")
	}
}
