// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"time"
)

// RegionalStandardStorageCost prices explicit billed-state byte counts and
// operation counts. It is a capacity/operation subtotal, not a complete bucket
// or deployment forecast, observed inventory, retention proof, or spending cap.
type RegionalStandardStorageCost struct {
	calculatedAt time.Time
	quotes       []PricingQuote
	micros       int64
	document     []byte
}

func (cost RegionalStandardStorageCost) FreshAt(at time.Time) bool {
	if cost.calculatedAt.IsZero() || at.Before(cost.calculatedAt) || len(cost.quotes) != 3 {
		return false
	}
	for _, quote := range cost.quotes {
		if !quote.FreshAt(at) {
			return false
		}
	}
	return true
}
func (cost RegionalStandardStorageCost) Micros(at time.Time) (int64, error) {
	if !cost.FreshAt(at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return cost.micros, nil
}
func (cost RegionalStandardStorageCost) JSON() []byte { return bytes.Clone(cost.document) }

// PriceRegionalStandardStorage requires all three rates, including for zero-usage components.
// Each component rounds upward independently; no free allowance, discount,
// fixed-length month or automatic expiry/deletion of stored bytes is assumed.
func (catalog PricingCatalog) PriceRegionalStandardStorage(usage pricing.RegionalStandardStorageUsage, at time.Time) (RegionalStandardStorageCost, error) {
	type component struct {
		Product  pricing.RegionalStorageProduct `json:"product"`
		Quantity json.Number                    `json:"baseQuantity"`
		Unit     string                         `json:"baseUnit"`
		Micros   int64                          `json:"amountMicros"`
		Quote    json.RawMessage                `json:"quote"`
	}
	var components []component
	var quotes []PricingQuote
	var total int64
	for _, product := range []pricing.RegionalStorageProduct{pricing.RegionalStandardCapacity, pricing.RegionalStandardClassA, pricing.RegionalStandardClassB} {
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return RegionalStandardStorageCost{}, catalogReadError(ReadFailureInvalid)
		}
		quote, err := catalog.SelectRegionalStandardStorage(product, at)
		if err != nil {
			return RegionalStandardStorageCost{}, err
		}
		amount, err := quote.ConservativeMicros(quantity, unit, at)
		if err != nil || amount < 0 || total > math.MaxInt64-amount {
			return RegionalStandardStorageCost{}, catalogReadError(ReadFailureSchema)
		}
		total += amount
		quotes = append(quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
	}
	data, err := json.Marshal(struct {
		Schema         string                               `json:"schema"`
		Usage          pricing.RegionalStandardStorageUsage `json:"usage"`
		Currency       string                               `json:"currency"`
		SubtotalMicros int64                                `json:"subtotalMicros"`
		Excluded       []string                             `json:"excluded"`
		CalculatedAt   time.Time                            `json:"calculatedAt"`
		Components     []component                          `json:"components"`
	}{"ctrldb.ctrlboard.dev/regional-standard-storage-cost/v1", usage, "USD", total, []string{"transfer", "replication", "other-storage-classes", "tagging-operations"}, at.UTC(), components})
	if err != nil {
		return RegionalStandardStorageCost{}, catalogReadError(ReadFailureSchema)
	}
	return RegionalStandardStorageCost{at.UTC(), quotes, total, data}, nil
}
