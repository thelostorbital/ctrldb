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

// PublicNATCost prices explicit usage assumptions from a live Networking
// catalog. It excludes outbound network transfer and logging, is not a spending
// cap, and does not prove that provider allocation will remain at these counts.
type PublicNATCost struct {
	calculatedAt time.Time
	quotes       []PricingQuote
	micros       int64
	document     []byte
}

func (cost PublicNATCost) FreshAt(at time.Time) bool {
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
func (cost PublicNATCost) Micros(at time.Time) (int64, error) {
	if !cost.FreshAt(at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return cost.micros, nil
}
func (cost PublicNATCost) JSON() []byte { return bytes.Clone(cost.document) }

// PricePublicNAT requires all three rates, including for zero-usage components.
// Each component rounds upward independently; no free allowance, discount,
// fixed-length month or unobserved flat gateway price is assumed.
func (catalog PricingCatalog) PricePublicNAT(usage pricing.PublicNATUsage, at time.Time) (PublicNATCost, error) {
	type component struct {
		Product  pricing.PublicNATProduct `json:"product"`
		Quantity json.Number              `json:"baseQuantity"`
		Unit     string                   `json:"baseUnit"`
		Micros   int64                    `json:"amountMicros"`
		Quote    json.RawMessage          `json:"quote"`
	}
	var components []component
	var quotes []PricingQuote
	var total int64
	for _, product := range []pricing.PublicNATProduct{pricing.PublicNATGateway, pricing.PublicNATIP, pricing.PublicNATData} {
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return PublicNATCost{}, catalogReadError(ReadFailureInvalid)
		}
		quote, err := catalog.SelectPublicNAT(product, at)
		if err != nil {
			return PublicNATCost{}, err
		}
		amount, err := quote.ConservativeMicros(quantity, unit, at)
		if err != nil || amount < 0 || total > math.MaxInt64-amount {
			return PublicNATCost{}, catalogReadError(ReadFailureSchema)
		}
		total += amount
		quotes = append(quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
	}
	data, err := json.Marshal(struct {
		Schema         string                 `json:"schema"`
		Usage          pricing.PublicNATUsage `json:"usage"`
		Currency       string                 `json:"currency"`
		SubtotalMicros int64                  `json:"subtotalMicros"`
		Excluded       []string               `json:"excluded"`
		CalculatedAt   time.Time              `json:"calculatedAt"`
		Components     []component            `json:"components"`
	}{"ctrldb.ctrlboard.dev/public-nat-cost/v1", usage, "USD", total, []string{"outbound-network-transfer", "logging"}, at.UTC(), components})
	if err != nil {
		return PublicNATCost{}, catalogReadError(ReadFailureSchema)
	}
	return PublicNATCost{at.UTC(), quotes, total, data}, nil
}
