// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

// DiskGrowthUsage contains detached quantities, not prices or live evidence.
// Current covers compute and both allocated disks; Increment covers only the
// additional data-disk capacity. A full forecast must also price every other
// deployment cost group. The caller must prove current resource identities,
// machine observation freshness and any preceding successful growth chain.
type DiskGrowthUsage struct {
	Current   []PlannedInfrastructureUsage
	Increment PlannedInfrastructureUsage
}

// DiskGrowthInfrastructureUsage projects an existing deployment without
// extending its old provisioning approval. approvedAt is the ORIGINAL approval
// time, used only to validate historical plan inputs. No plan timestamps or
// resource-absence evidence are changed. Pricing must use new observations.
func (p Plan) DiskGrowthInfrastructureUsage(machine observation.MachineType, currentGiB, newGiB, seconds int64, approvedAt time.Time) (DiskGrowthUsage, error) {
	fail := func() (DiskGrowthUsage, error) {
		return DiskGrowthUsage{}, rejected("disk growth usage requires the original reviewed shape and increasing allocated capacity")
	}
	if !growthUTC(approvedAt) || currentGiB <= 0 || newGiB <= currentGiB || newGiB > 65536 || seconds < 60 {
		return fail()
	}
	// This method validates the pinned shape and original disk requests at the
	// historical approval time; returned values carry no observation timestamp.
	original, err := p.InfrastructureUsageForShape(machine, seconds, approvedAt)
	if err != nil || len(original) != 4 || original[2].ResourceID != "boot-disk" || original[3].ResourceID != "data-disk" || currentGiB < original[3].Usage.Capacity {
		return fail()
	}
	original[3].Usage.Capacity = currentGiB
	increment := original[3]
	increment.Usage.Capacity = newGiB - currentGiB
	for _, item := range append(append([]PlannedInfrastructureUsage(nil), original...), increment) {
		if _, _, err := item.Usage.BaseQuantity(); err != nil {
			return fail()
		}
	}
	return DiskGrowthUsage{original, increment}, nil
}
