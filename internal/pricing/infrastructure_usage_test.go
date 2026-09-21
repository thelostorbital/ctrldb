// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"math"
	"testing"
)

func TestInfrastructureUsageExactBaseQuantities(t *testing.T) {
	for _, tc := range []struct {
		usage          InfrastructureUsage
		quantity, unit string
	}{
		{InfrastructureUsage{E2Core, 2, "vCPU", 3600}, "7200", "s"},
		{InfrastructureUsage{E2Memory, 8192, "MiB", 3600}, "30923764531200", "By.s"},
		{InfrastructureUsage{ZonalBalancedDisk, 100, "GiB", 2678400}, "287591010140160000", "By.s"},
		{InfrastructureUsage{ZonalSSDDisk, 1, "GiB", 1}, "1073741824", "By.s"},
		{InfrastructureUsage{ZonalStandardDisk, 1, "GiB", 1}, "1073741824", "By.s"},
		{InfrastructureUsage{E2Memory, math.MaxInt64, "MiB", 1}, "9671406556917033396600832", "By.s"},
	} {
		got, unit, err := tc.usage.BaseQuantity()
		if err != nil || got.String() != tc.quantity || unit != tc.unit {
			t.Fatalf("%+v: %s %s %v", tc.usage, got, unit, err)
		}
	}
}

func TestInfrastructureUsageRejectsGuessedUnitsAndInvalidCapacity(t *testing.T) {
	for _, usage := range []InfrastructureUsage{
		{}, {E2Core, 0, "vCPU", 60}, {E2Core, -1, "vCPU", 60},
		{E2Core, 1, "vCPU", 0}, {E2Core, 1, "vCPU", -1},
		{E2Core, 1, "core", 60}, {E2Memory, 8, "GiB", 60},
		{ZonalBalancedDisk, 100, "GB", 60}, {ZonalStandardDisk, 100, "MiB", 60},
		{InfrastructureProduct("regional-pd"), 100, "GiB", 60},
	} {
		if _, _, err := usage.BaseQuantity(); err == nil {
			t.Fatalf("accepted %+v", usage)
		}
	}
}
