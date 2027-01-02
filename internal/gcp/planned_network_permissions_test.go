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

func TestPlannedNetworkPermissions(t *testing.T) {
	for _, fault := range []string{"none", "denied", "boundary unknown", "boundary missing", "context drift", "project identity drift", "appeared", "expired", "canceled", "provider failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, request, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source)
			requests, err := plan.NetworkRequests(fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(requests[0].Body, &body) != nil {
				t.Fatal("fixture")
			}
			target := networkCreateIAMTarget{"operator@example.invalid", requests[0].Project, body.Name}
			raw := networkCreateIAMFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			if fault == "denied" {
				raw = networkCreateIAMFixture(t, target, "CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
			}
			if fault == "boundary unknown" {
				raw = networkCreateIAMFixture(t, target, "UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO")
			}
			if fault == "boundary missing" {
				raw = strings.ReplaceAll(raw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
			}
			scriptResponse(t, sdk, "compute_networks_list", "[]", 0)
			if fault == "appeared" {
				collision := `[{"name":"` + target.Name + `","selfLink":"https://www.googleapis.com/compute/v1/projects/` + target.Project + `/global/networks/` + target.Name + `"}]`
				scriptResponseSequence(t, sdk, "compute_networks_list", "[]", "[]", collision)
			}
			if fault == "project identity drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + raw + "'\n"
			if fault == "context drift" {
				other := strings.Replace(raw, body.Name, "foreign-network", 1)
				program = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/net-once\" ]; then printf '%s' '" + other + "'; else touch \"$CLOUDSDK_CONFIG/net-once\"; printf '%s' '" + raw + "'; fi\n"
			}
			if fault == "provider failure" {
				program = "#!/bin/sh\nprintf 'SYNTHETIC_SECRET' >&2\nexit 1\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired" {
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			}
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedNetworkPermissions(ctx, plan)
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, fixedClock()) || proof.ProjectNumber() != "123456789" {
					t.Fatal(err)
				}
				if proof.FreshFor(provision.Plan{}, fixedClock()) || proof.FreshFor(plan, fixedClock().Add(30*time.Second)) || proof.FreshFor(plan, fixedClock().Add(-time.Second)) {
					t.Fatal("scope escaped")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable receipt")
				}
				broken := proof
				broken.decision = diskLabelIAMWire{}
				if broken.FreshFor(plan, fixedClock()) {
					t.Fatal("lost boundary evidence accepted")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe permission proof", fault)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "canceled" || fault == "expired") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("read mutated provider")
				}
			}
		})
	}
}
