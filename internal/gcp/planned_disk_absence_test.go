// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"strings"
	"testing"
	"time"
)

func TestPlannedDiskAbsence(t *testing.T) {
	for _, fault := range []string{"none", "collision", "appears", "null", "malformed", "denied", "expired", "zero plan", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source)
			request, err := plan.DiskRequest("boot-disk", fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var body provisionedDiskBody
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("fixture")
			}
			link := "https://www.googleapis.com/compute/v1/projects/" + request.Project + "/zones/" + request.Zone
			collision := `[{"name":"` + body.Name + `","zone":"` + link + `","selfLink":"` + link + `/disks/` + body.Name + `"}]`
			raw, code := "[]", 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "collision":
				raw = collision
			case "null":
				raw = "null"
			case "malformed":
				raw = "[{}]"
			case "denied":
				raw = "SYNTHETIC_SECRET"
				code = 1
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(30 * time.Second) }
			case "zero plan":
				plan = provision.Plan{}
			case "canceled":
				cancel()
			}
			if fault == "appears" {
				scriptResponseSequence(t, sdk, "compute_disks_list", "[]", collision)
			} else {
				scriptResponse(t, sdk, "compute_disks_list", raw, code)
			}
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedDiskAbsence(ctx, plan, "boot-disk")
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, "boot-disk", fixedClock()) {
					t.Fatal("absence rejected", err)
				}
				if proof.FreshFor(plan, "data-disk", fixedClock()) || proof.FreshFor(plan, "boot-disk", fixedClock().Add(30*time.Second)) || proof.FreshFor(plan, "boot-disk", fixedClock().Add(-time.Second)) {
					t.Fatal("scope escaped")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable evidence")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe absence accepted")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider data leaked")
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "expired" || fault == "zero plan" || fault == "canceled") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			if fault == "none" && len(calls) != 6 {
				t.Fatal("missing repeated reads", calls)
			}
			for _, call := range calls {
				if strings.Contains(call, "disks list") && (strings.Contains(call, "--filter") || strings.Contains(call, "--limit") || !strings.Contains(call, "--project=example-project") || !strings.Contains(call, "--account=operator@example.invalid")) {
					t.Fatal("incomplete or unscoped listing")
				}
			}
		})
	}
}
func TestPlannedDiskAbsenceRejectsAmbiguousInventories(t *testing.T) {
	const row = `{"name":"other-disk","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/other-disk"}`
	valid := "[" + row + "]"
	if !plannedDiskAbsent([]byte(valid), "example-project", "us-central1-a", "new-disk") {
		t.Fatal("unrelated disk refused")
	}
	for _, raw := range []string{"null", "{}", "[{}]", valid + "{}", "[" + row + "," + row + "]", strings.Replace(valid, `"name":`, `"Name":`, 1), strings.Replace(valid, `"name":"other-disk"`, `"name":"other-disk","name":"other-disk"`, 1), strings.Replace(valid, "example-project", "foreign-project", 1), strings.Replace(valid, "/disks/other-disk", "/disks/foreign", 1), strings.Replace(valid, `"zone":`, `"unknown":true,"zone":`, 1)} {
		if plannedDiskAbsent([]byte(raw), "example-project", "us-central1-a", "new-disk") {
			t.Fatal("malformed inventory accepted")
		}
	}
}
