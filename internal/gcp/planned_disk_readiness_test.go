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

func TestPlannedDiskReadiness(t *testing.T) {
	for _, fault := range []string{"boot", "data", "collision", "denied", "final source changed", "identity drift", "expired", "canceled", "wrong-id"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, image := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			observed, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, observed)
			id := "boot-disk"
			if fault == "data" || fault == "identity drift" {
				id = "data-disk"
			}
			req, err := plan.DiskRequest(id, fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var body provisionedDiskBody
			if json.Unmarshal(req.Body, &body) != nil {
				t.Fatal("fixture")
			}
			target := diskLabelIAMTarget{"operator@example.invalid", req.Project, req.Zone, body.Name}
			label := diskLabelFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			project := strings.ReplaceAll(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", "compute.disks.create")
			if fault == "denied" {
				label = diskLabelFixture(t, target, "CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
			}
			python := filepath.Join(t.TempDir(), "python")
			// The contextual label check receives the probe target; the project
			// creation check receives the closed project request.
			script := "#!/bin/sh\ncase \"$6\" in *'\"probe\":'*) printf '%s' '" + label + "';; *) printf '%s' '" + project + "';; esac\n"
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			inventory := "[]"
			if fault == "collision" {
				link := "https://www.googleapis.com/compute/v1/projects/" + req.Project + "/zones/" + req.Zone
				inventory = `[{"name":"` + body.Name + `","zone":"` + link + `","selfLink":"` + link + `/disks/` + body.Name + `"}]`
			}
			scriptResponse(t, sdk, "compute_disks_list", inventory, 0)
			if fault == "final source changed" {
				changed := strings.Replace(image, `"id":"12345"`, `"id":"54321"`, 1)
				if changed == image {
					t.Fatal("image mutation missing")
				}
				scriptResponseSequence(t, sdk, "compute_images_describe-from-family_ubuntu-2204-lts", image, image, changed)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired" {
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			}
			if fault == "wrong-id" {
				id = "foreign"
			}
			if fault == "identity drift" {
				original := `{"projectId":"example-project","projectNumber":"123456789012","lifecycleState":"ACTIVE"}`
				changed := strings.Replace(original, "123456789012", "123456789013", 1)
				scriptResponseSequence(t, sdk, "projects_describe_example-project", original, changed)
			}
			before := len(commandLog(t, sdk))
			got, err := c.ObservePlannedDiskReadiness(ctx, plan, id)
			if fault == "boot" || fault == "data" {
				if err != nil || !got.FreshFor(plan, id, fixedClock()) || got.ValidUntil().After(fixedClock().Add(30*time.Second)) {
					t.Fatal("readiness missing/unbounded", err)
				}
				if got.FreshFor(plan, id, got.ValidUntil()) || got.FreshFor(provision.Plan{}, id, fixedClock()) || got.FreshFor(plan, "foreign", fixedClock()) {
					t.Fatal("readiness escaped scope")
				}
				raw := string(got.JSON())
				got.JSON()[0] = '!'
				if string(got.JSON()) != raw {
					t.Fatal("aliased receipt")
				}
				var wire struct {
					Permissions json.RawMessage
					BootSource  json.RawMessage
				}
				if json.Unmarshal(got.JSON(), &wire) != nil || len(wire.Permissions) == 0 || (len(wire.BootSource) > 0) != (fault == "boot") {
					t.Fatal("incomplete receipt")
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("invalid readiness admitted")
			}
			calls := commandLog(t, sdk)[before:]
			if fault == "final source changed" {
				count := 0
				for _, call := range calls {
					if strings.Contains(call, "images describe-from-family") {
						count++
					}
				}
				if count != 3 {
					t.Fatal("final image revalidation was not reached", count)
				}
			}
			if (fault == "canceled" || fault == "expired" || fault == "wrong-id") && len(calls) > 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("readiness mutated provider")
				}
			}
		})
	}
}
