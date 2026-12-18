// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"math/big"
	"strconv"
)

// RegionalStandardStorageUsage forecasts one constant-capacity interval for
// regional flat-namespace STANDARD objects. The three byte counts are disjoint
// billed states, including held objects in the appropriate state. They are
// explicit assumptions, not inferred from retention rules or deletion intent.
// Use separate intervals for growth/state changes; include retention tails and
// each independent copy. Other classes and transfers require separate pricing.
type RegionalStandardStorageUsage struct {
	Seconds          int64 `json:"seconds"`
	LiveBytes        int64 `json:"liveBytes"`
	NoncurrentBytes  int64 `json:"noncurrentBytes"`
	SoftDeletedBytes int64 `json:"softDeletedBytes"`
	ClassAOperations int64 `json:"classAOperations"`
	ClassBOperations int64 `json:"classBOperations"`
}

func (u RegionalStandardStorageUsage) BaseQuantity(product RegionalStorageProduct) (json.Number, string, error) {
	if u.Seconds <= 0 || u.LiveBytes < 0 || u.NoncurrentBytes < 0 || u.SoftDeletedBytes < 0 || u.ClassAOperations < 0 || u.ClassBOperations < 0 {
		return "", "", ErrInvalidCatalogExpression
	}
	switch product {
	case RegionalStandardCapacity:
		total := new(big.Int).Add(big.NewInt(u.LiveBytes), big.NewInt(u.NoncurrentBytes))
		total.Add(total, big.NewInt(u.SoftDeletedBytes))
		total.Mul(total, big.NewInt(u.Seconds))
		return json.Number(total.String()), "By.s", nil
	case RegionalStandardClassA:
		return json.Number(strconv.FormatInt(u.ClassAOperations, 10)), "count", nil
	case RegionalStandardClassB:
		return json.Number(strconv.FormatInt(u.ClassBOperations, 10)), "count", nil
	default:
		return "", "", ErrUnpricedSelection
	}
}
