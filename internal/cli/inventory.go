// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func (run *invocation) printInventory(observed observation.ProvisioningInventory) {
	run.outputf("Project inventory: %s; account %s", observed.Project(), observed.Account())
	run.outputf("Manifest locations: region %s; zone %s", observed.Region(), observed.Zone())
	run.outputf("Observed %s; valid until %s; Cloud SDK %s", observed.ObservedAt().Format(time.RFC3339), observed.ValidUntil().Format(time.RFC3339), observed.GcloudVersion())
	run.outputf("Scope: %d resource kinds across the project; includes resources outside this environment.", len(observation.ProvisioningResourceKinds()))
	run.outputf("Ownership, deletion authority and database health are unverified.")
	resources := observed.Resources()
	for _, kind := range observation.ProvisioningResourceKinds() {
		count := 0
		for _, resource := range resources {
			if resource.Kind != kind {
				continue
			}
			count++
			identity := resource.ImmutableID
			if identity == "" {
				identity = "not observed"
			}
			run.outputf("  %s %s (%s)", kind, resource.Name, resource.Location)
			run.outputf("    provider: %s; immutable ID: %s", resource.ProviderID, identity)
		}
		if count == 0 {
			run.outputf("  %s (none observed)", kind)
		}
	}
	run.outputf("Inventory APIs:")
	for _, service := range observed.APIs() {
		run.outputf("  %s (%s)", service.Name, service.State)
	}
}
