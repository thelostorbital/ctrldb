// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"math/big"
)

// InfrastructureUsage describes allocated capacity for one continuous billing
// interval. Capacity is vCPU for E2Core, MiB for E2Memory, and GiB for disks.
// Seconds is explicit; no fixed-length billing month is assumed. Compute
// callers must include the provider's minimum charged duration per start.
// This input is not evidence of machine shape or deployment configuration.
type InfrastructureUsage struct {
	Product      InfrastructureProduct `json:"product"`
	Capacity     int64                 `json:"capacity"`
	CapacityUnit string                `json:"capacityUnit"`
	Seconds      int64                 `json:"seconds"`
}

// BaseQuantity returns exact CPU-seconds or byte-seconds. Provider rate
// conversion, including the catalog's disk-month definition, is applied later
// by CatalogExpression. Large intermediate values never wrap int64.
func (usage InfrastructureUsage) BaseQuantity() (json.Number, string, error) {
	if usage.Capacity <= 0 || usage.Seconds <= 0 {
		return "", "", ErrInvalidCatalogExpression
	}
	expected, base, multiplier := "", "", int64(1)
	switch usage.Product {
	case E2Core:
		expected, base = "vCPU", "s"
	case E2Memory:
		expected, base, multiplier = "MiB", "By.s", 1<<20
	case ZonalBalancedDisk, ZonalSSDDisk, ZonalStandardDisk:
		expected, base, multiplier = "GiB", "By.s", 1<<30
	default:
		return "", "", ErrUnpricedSelection
	}
	if usage.CapacityUnit != expected {
		return "", "", ErrInvalidCatalogExpression
	}
	quantity := new(big.Int).Mul(big.NewInt(usage.Capacity), big.NewInt(usage.Seconds))
	quantity.Mul(quantity, big.NewInt(multiplier))
	return json.Number(quantity.String()), base, nil
}
