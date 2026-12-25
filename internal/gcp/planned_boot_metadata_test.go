// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"strings"
	"testing"
	"time"
)

func TestPlannedBootMetadataRevalidation(t *testing.T) {
	for _, fault := range []string{"none", "aged review", "project fingerprint", "zone fingerprint", "unsafe key", "missing review", "expired", "future", "canceled", "zero plan", "expires during reads", "clock rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			zone := `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`
			scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
			scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", zone, 0)
			metadata, err := c.ObserveBootMetadata(context.Background(), r.Account, r.Project, "us-central1-a")
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source, metadata)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "project fingerprint":
				scriptResponse(t, sdk, "compute_project-info_describe", strings.ReplaceAll(projectBootFixture, "YWJjZA==", "YWJjZQ=="), 0)
			case "zone fingerprint":
				scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", strings.ReplaceAll(zone, "YWJjZA==", "YWJjZQ=="), 0)
			case "unsafe key":
				scriptResponse(t, sdk, "compute_project-info_describe", strings.ReplaceAll(projectBootFixture, "ssh-keys", "startup-script"), 0)
			case "missing review":
				plan = plannedSourceFixture(t, source)
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "future":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			case "canceled":
				cancel()
			case "zero plan":
				plan = provision.Plan{}
			case "expires during reads", "clock rollback":
				count := 0
				c.clock = func() time.Time {
					count++
					if count <= 2 {
						return fixedClock()
					}
					if fault == "clock rollback" {
						return fixedClock().Add(-time.Second)
					}
					return fixedClock().Add(time.Hour)
				}
			case "aged review":
				c.clock = func() time.Time { return fixedClock().Add(31 * time.Second) }
			case "none":
				c.clock = func() time.Time { return fixedClock().Add(time.Second) }
			}
			before := len(commandLog(t, sdk))
			proof, err := c.RevalidatePlannedBootMetadata(ctx, plan)
			if fault == "aged review" {
				if err != nil || !proof.FreshFor(plan, fixedClock().Add(31*time.Second)) {
					t.Fatal("fresh revalidation of aged review refused", err)
				}
				return
			}
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, fixedClock().Add(time.Second)) {
					t.Fatal("current metadata refused", err)
				}
				if proof.FreshFor(plan, fixedClock()) || proof.FreshFor(plan, proof.validUntil) || proof.FreshFor(provision.Plan{}, fixedClock().Add(time.Second)) {
					t.Fatal("proof escaped plan/time")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable evidence")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe metadata matched review")
			}
			if fault == "missing review" || fault == "expired" || fault == "future" || fault == "canceled" || fault == "zero plan" {
				if len(commandLog(t, sdk)) != before {
					t.Fatal("invalid prerequisite dispatched")
				}
			}
		})
	}
}
