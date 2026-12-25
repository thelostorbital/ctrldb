// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

var pricedE2Machine = regexp.MustCompile(`^e2-(standard|highmem|highcpu)-(2|4|8|16|32)$`)

// PlannedInfrastructureUsage is detached review data. It binds a capacity
// projection to a named plan resource; it is not a quote or mutation authority.
type PlannedInfrastructureUsage struct {
	ResourceID string                      `json:"resourceId"`
	Usage      pricing.InfrastructureUsage `json:"usage"`
}

// InfrastructureUsage projects one continuously running interval from the
// current reviewed plan and fresh scoped inventory. It includes allocated
// boot/data disk capacity even when filesystem usage is lower. At least 60
// seconds are required for the compute minimum; repeated starts and restore
// workloads require separate intervals. No monthly duration is inferred.
// Only predefined, non-shared E2 machines have a supported component-rate
// mapping. Other shapes must not silently inherit these CPU/memory rates.
func (p Plan) InfrastructureUsage(inventory observation.ProvisioningInventory, seconds int64, at time.Time) ([]PlannedInfrastructureUsage, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" || seconds < 60 || !inventory.FreshAt(at) {
		return nil, rejected("cost projection requires current plan, inventory and charged interval")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil {
		return nil, rejected("cost projection plan")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return nil, rejected("cost projection manifest")
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return nil, err
	}
	if inventory.ManifestSHA256() != c.Revision() || inventory.Account() != wire.Account || inventory.Project() != c.Project() || inventory.Region() != c.Region() || inventory.Zone() != c.Zone() {
		return nil, rejected("cost projection inventory differs from reviewed plan")
	}
	if wire.PricingShape == nil && inventory.Revision() != wire.InventoryRevision {
		// Older review artifacts did not pin the relevant shape independently.
		return nil, rejected("cost projection inventory differs from reviewed plan; generate a new plan")
	}
	if err := validateNewResourceNames(c, wire.Resources, inventory); err != nil {
		return nil, err
	}
	machine, err := pricedMachine(c, inventory)
	if err != nil {
		return nil, err
	}
	if wire.PricingShape != nil && machine != *wire.PricingShape {
		return nil, rejected("cost projection machine shape differs from reviewed plan")
	}
	return infrastructureUsage(c.Project(), c.Zone(), machine, wire.DiskRequests, seconds)
}

// InfrastructureUsageForShape reprices a reviewed capacity projection against
// a freshly observed, exactly matching machine shape. It makes no assertion
// that target resources are absent or owned; execution checks that separately.
func (p Plan) InfrastructureUsageForShape(machine observation.MachineType, seconds int64, at time.Time) ([]PlannedInfrastructureUsage, error) {
	review, err := p.Review(at)
	var wire planWire
	if err != nil || review.Validity != "current" || seconds < 60 || json.Unmarshal(p.encoded, &wire) != nil || wire.PricingShape == nil || machine != *wire.PricingShape {
		return nil, rejected("cost refresh requires the exact reviewed machine shape")
	}
	// Compile and Parse bind PricingShape to the manifest's exact machine and
	// zone, and Project to its project. Review above checks those same sealed
	// bytes and the current window. Re-decoding the immutable manifest here
	// provides no new observation; keep the pricing-specific checks below.
	matches := pricedE2Machine.FindStringSubmatch(machine.Name)
	if len(matches) != 3 || machine.Deprecated || machine.SharedCPU || machine.MemoryMiB <= 0 {
		return nil, rejected("machine has no supported component pricing mapping")
	}
	cpus, _ := strconv.ParseInt(matches[2], 10, 64)
	if machine.GuestCPUs != cpus {
		return nil, rejected("machine pricing shape changed")
	}
	return infrastructureUsage(wire.Project, machine.Zone, machine, wire.DiskRequests, seconds)
}

// Both callers checked the current sealed plan and decoded these requests in
// this call. Reuse that decoding, not a prior call's validity or provider data.
func infrastructureUsage(project, zone string, machine observation.MachineType, disks []DiskCreationRequest, seconds int64) ([]PlannedInfrastructureUsage, error) {
	result := []PlannedInfrastructureUsage{
		{"instance", pricing.InfrastructureUsage{Product: pricing.E2Core, Capacity: machine.GuestCPUs, CapacityUnit: "vCPU", Seconds: seconds}},
		{"instance", pricing.InfrastructureUsage{Product: pricing.E2Memory, Capacity: machine.MemoryMiB, CapacityUnit: "MiB", Seconds: seconds}},
	}
	for _, id := range []string{"boot-disk", "data-disk"} {
		var disk DiskCreationRequest
		found := false
		for _, request := range disks {
			if request.ResourceID == id {
				disk, found = request, true
				break
			}
		}
		if !found {
			return nil, rejected("disk review missing")
		}
		var body diskInsertBody
		if json.Unmarshal(disk.Body, &body) != nil || disk.Project != project || disk.Zone != zone {
			return nil, rejected("cost projection disk scope")
		}
		prefix := "projects/" + project + "/zones/" + zone + "/diskTypes/"
		if !strings.HasPrefix(body.Type, prefix) {
			return nil, rejected("cost projection disk type scope")
		}
		products := map[string]pricing.InfrastructureProduct{"pd-balanced": pricing.ZonalBalancedDisk, "pd-ssd": pricing.ZonalSSDDisk, "pd-standard": pricing.ZonalStandardDisk}
		product, ok := products[strings.TrimPrefix(body.Type, prefix)]
		size, err := strconv.ParseInt(body.SizeGb, 10, 64)
		if !ok || err != nil || size <= 0 {
			return nil, rejected("cost projection disk capacity")
		}
		result = append(result, PlannedInfrastructureUsage{id, pricing.InfrastructureUsage{Product: product, Capacity: size, CapacityUnit: "GiB", Seconds: seconds}})
	}
	return result, nil
}

func pricedMachine(c config.ProvisioningConfiguration, inventory observation.ProvisioningInventory) (observation.MachineType, error) {
	matches := pricedE2Machine.FindStringSubmatch(c.MachineType())
	if len(matches) != 3 {
		return observation.MachineType{}, rejected("machine has no supported component pricing mapping")
	}
	cpus, _ := strconv.ParseInt(matches[2], 10, 64)
	var selected observation.MachineType
	count := 0
	for _, machine := range inventory.MachineTypes() {
		if machine.Name != c.MachineType() || machine.Zone != c.Zone() {
			continue
		}
		count++
		selected = machine
	}
	if count != 1 || selected.Deprecated || selected.SharedCPU || selected.GuestCPUs != cpus || selected.MemoryMiB <= 0 {
		return observation.MachineType{}, rejected("machine pricing requires one compatible observed shape")
	}
	return selected, nil
}
