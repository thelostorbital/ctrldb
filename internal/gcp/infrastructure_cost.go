// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

// InfrastructureCost is a single capacity/duration calculation bound to a
// fresh provider quote. It is a component, not a complete deployment estimate,
// proof of allocated resources, spending cap, or authorization to mutate.
type InfrastructureCost struct {
	usage        pricing.InfrastructureUsage
	quantity     json.Number
	unit         string
	micros       int64
	quote        PricingQuote
	calculatedAt time.Time
}

// PriceInfrastructure selects the exact product and region from this catalog
// and prices its supplied capacity/duration without extending rate freshness.
// Callers must derive usage from the reviewed plan and independently verified
// machine shape; E2 shared-core bundled prices cannot use E2Core/E2Memory.
func (catalog PricingCatalog) PriceInfrastructure(usage pricing.InfrastructureUsage, at time.Time) (InfrastructureCost, error) {
	quantity, unit, err := usage.BaseQuantity()
	if err != nil {
		return InfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	quote, err := catalog.SelectInfrastructure(usage.Product, at)
	if err != nil {
		return InfrastructureCost{}, err
	}
	micros, err := quote.ConservativeMicros(quantity, unit, at)
	if err != nil {
		return InfrastructureCost{}, catalogReadError(ReadFailureSchema)
	}
	return InfrastructureCost{usage: usage, quantity: quantity, unit: unit, micros: micros, quote: quote, calculatedAt: at.UTC()}, nil
}

func (cost InfrastructureCost) FreshAt(at time.Time) bool {
	return !cost.calculatedAt.IsZero() && !at.Before(cost.calculatedAt) && cost.quote.FreshAt(at)
}

func (cost InfrastructureCost) Micros(at time.Time) (int64, error) {
	if !cost.FreshAt(at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return cost.micros, nil
}

// JSON preserves the usage and original quote even after expiry for review.
// It does not restore an executable capability when read back from disk.
func (cost InfrastructureCost) JSON() []byte {
	if cost.calculatedAt.IsZero() {
		return nil
	}
	encoded, err := json.Marshal(struct {
		Schema       string                      `json:"schema"`
		Usage        pricing.InfrastructureUsage `json:"usage"`
		BaseQuantity json.Number                 `json:"baseQuantity"`
		BaseUnit     string                      `json:"baseUnit"`
		AmountMicros int64                       `json:"amountMicros"`
		Currency     string                      `json:"currency"`
		CalculatedAt time.Time                   `json:"calculatedAt"`
		Quote        json.RawMessage             `json:"quote"`
	}{"ctrldb.ctrlboard.dev/infrastructure-component-cost/v1", cost.usage, cost.quantity, cost.unit, cost.micros, "USD", cost.calculatedAt, cost.quote.JSON()})
	if err != nil {
		return nil
	}
	return encoded
}
