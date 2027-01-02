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
			case "appeared":
				req, _ := plan.DiskRequest(id, fixedClock())
				var body provisionedDiskBody
				_ = json.Unmarshal(req.Body, &body)
				link := "https://www.googleapis.com/compute/v1/projects/" + req.Project + "/zones/" + req.Zone
				scriptResponse(t, sdk, "compute_disks_list", `[{"name":"`+body.Name+`","zone":"`+link+`","selfLink":"`+link+`/disks/`+body.Name+`"}]`, 0)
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
			req, _ := plan.DiskRequest(id, fixedClock())
			var diskBody provisionedDiskBody
			_ = json.Unmarshal(req.Body, &diskBody)
			target := diskLabelIAMTarget{"operator@example.invalid", req.Project, req.Zone, diskBody.Name}
			labelRaw := diskLabelFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			if fault == "denied" {
				labelRaw = diskLabelFixture(t, target, "CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
			}
			if fault == "unknown" {
				labelRaw = diskLabelFixture(t, target, "UNKNOWN_INFO", "UNKNOWN_INFO", "NOT_DENIED", "ALLOWED")
			}
			// The label branch leaves a marker so a refused project prerequisite
			// can be shown to stop before the contextual label check.
			labelProgram := "touch \"$CLOUDSDK_CONFIG/label-checked\"\nprintf '%s' '" + labelRaw + "'\n"
			if fault == "provider failure" {
				labelProgram = "touch \"$CLOUDSDK_CONFIG/label-checked\"\nprintf 'SYNTHETIC_SECRET' >&2\nexit 1\n"
			}
			if fault == "drift" {
				labelProgram = "touch \"$CLOUDSDK_CONFIG/label-checked\"\nif [ -f \"$CLOUDSDK_CONFIG/label-once\" ]; then printf '%s' '" + diskLabelFixture(t, target, "UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO") + "'; else touch \"$CLOUDSDK_CONFIG/label-once\"; printf '%s' '" + labelRaw + "'; fi\n"
			}
			// The contextual label check receives the probe target; the project
			// creation check receives the closed project request.
			program = "#!/bin/sh\ncase \"$6\" in *'\"probe\":'*) \n" + labelProgram + ";;\n*)\n" + strings.TrimPrefix(program, "#!/bin/sh\n") + ";;\nesac\n"
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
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
				weakened = proof
				weakened.label = diskLabelIAMWire{}
				if weakened.FreshFor(plan, id, fixedClock()) {
					t.Fatal("proof without label boundary usable")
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
			if _, statErr := os.Stat(filepath.Join(sdk, "label-checked")); strings.HasPrefix(fault, "boundary ") && statErr == nil {
				t.Fatal("label check ran after failed boundary prerequisite")
			}
			if fault == "missing source" || fault == "missing absence" || fault == "wrong disk absence" || fault == "expired" || fault == "canceled" {
				if len(calls) != 0 {
					t.Fatal("invalid prerequisite dispatched")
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
