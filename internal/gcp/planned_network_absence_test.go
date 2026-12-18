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

func TestPlannedNetworkAbsence(t *testing.T) {
	for _, fault := range []string{"none", "collision", "appears", "null", "malformed", "denied", "expires during reads", "clock rollback", "identity drift", "expired", "zero plan", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source)
			requests, err := plan.NetworkRequests(fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			request := requests[0]
			var body struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("fixture")
			}
			link := "https://www.googleapis.com/compute/v1/projects/" + request.Project + "/global/networks/"
			collision := `[{"name":"` + body.Name + `","selfLink":"` + link + body.Name + `"}]`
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
			case "identity drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789012","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"123456789013","lifecycleState":"ACTIVE"}`)
			case "expires during reads", "clock rollback":
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 1 {
						if fault == "clock rollback" {
							return fixedClock().Add(-time.Second)
						}
						return fixedClock().Add(30 * time.Second)
					}
					return fixedClock()
				}
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "zero plan":
				plan = provision.Plan{}
			case "canceled":
				cancel()
			}
			if fault == "appears" {
				scriptResponseSequence(t, sdk, "compute_networks_list", "[]", collision)
			} else {
				scriptResponse(t, sdk, "compute_networks_list", raw, code)
			}
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedNetworkAbsence(ctx, plan)
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, fixedClock()) {
					t.Fatal("absence rejected", err)
				}
				if proof.FreshFor(provision.Plan{}, fixedClock()) || proof.FreshFor(plan, fixedClock().Add(30*time.Second)) || proof.FreshFor(plan, fixedClock().Add(-time.Second)) {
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
			if fault == "none" {
				requireBracketedReads(t, calls, "compute networks list", 2, true)
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("absence observation mutated provider")
				}
				if strings.Contains(call, "networks list") && (strings.Contains(call, "--filter") || strings.Contains(call, "--limit") || !strings.Contains(call, "--project=example-project") || !strings.Contains(call, "--account=operator@example.invalid")) {
					t.Fatal("incomplete or unscoped listing")
				}
			}
		})
	}
}
func TestPlannedNetworkAbsenceRejectsAmbiguousInventories(t *testing.T) {
	const row = `{"name":"other-network","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/other-network"}`
	valid := "[" + row + "]"
	if !plannedNetworkAbsent([]byte(valid), "example-project", "new-network") {
		t.Fatal("unrelated network refused")
	}
	for _, raw := range []string{"null", "{}", "[{}]", valid + "{}", "[" + row + "," + row + "]", strings.Replace(valid, `"name":`, `"Name":`, 1), strings.Replace(valid, `"name":"other-network"`, `"name":"other-network","name":"other-network"`, 1), strings.Replace(valid, "example-project", "foreign-project", 1), strings.Replace(valid, "/networks/other-network", "/networks/foreign", 1), strings.Replace(valid, `"selfLink":`, `"unknown":true,"selfLink":`, 1)} {
		if plannedNetworkAbsent([]byte(raw), "example-project", "new-network") {
			t.Fatal("malformed inventory accepted")
		}
	}
}
