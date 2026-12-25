// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidCatalogExpression means a rate or quantity cannot be interpreted
// without guessing its units, sign, precision, or pricing semantics.
var ErrInvalidCatalogExpression = errors.New("invalid catalog pricing expression")

var catalogUnitPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.*/^_-]{0,63}$`)
var catalogExpressionFields = map[string]struct{}{
	"usageUnit": {}, "usageUnitDescription": {}, "baseUnit": {}, "baseUnitDescription": {},
	"displayQuantity": {}, "baseUnitConversionFactor": {}, "tieredRates": {},
	"startUsageAmount": {}, "unitPrice": {}, "currencyCode": {}, "units": {}, "nanos": {},
}

type catalogExpressionWire struct {
	UsageUnit            string            `json:"usageUnit"`
	UsageUnitDescription string            `json:"usageUnitDescription"`
	BaseUnit             string            `json:"baseUnit"`
	BaseUnitDescription  string            `json:"baseUnitDescription"`
	DisplayQuantity      json.RawMessage   `json:"displayQuantity"`
	Conversion           json.RawMessage   `json:"baseUnitConversionFactor"`
	Tiers                []catalogTierWire `json:"tieredRates"`
}

type catalogTierWire struct {
	Start json.RawMessage `json:"startUsageAmount"`
	Price struct {
		Currency string `json:"currencyCode"`
		Units    string `json:"units"`
		Nanos    int64  `json:"nanos"`
	} `json:"unitPrice"`
}

// CatalogExpression is an immutable, exact USD rate calculation. It uses the
// largest tier rate for all supplied usage: shared free allowances and volume
// discounts may already be consumed by other workloads. This is conservative
// only for the supplied quantity and SKU; it is not a complete deployment
// forecast, a billing guarantee, or evidence of current provider prices.
// Provider identity, SKU selection, location and freshness must be bound by
// the caller before using a calculation in a deployment review.
type CatalogExpression struct {
	usageUnit    string
	baseUnit     string
	conversion   *big.Rat
	maximumNanos *big.Int
}

// ParseCatalogExpression parses the PricingExpression object from the Cloud
// Billing v1 catalog, not the enclosing SKU or pagination response.
// https://docs.cloud.google.com/billing/docs/reference/rest/v1/services.skus/list
// Unknown fields, duplicate keys and unsupported numeric values fail closed.
func ParseCatalogExpression(encoded []byte) (CatalogExpression, error) {
	if len(encoded) == 0 || len(encoded) > 32768 || !utf8.Valid(encoded) || !json.Valid(encoded) {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	if err := rejectDuplicateKeysForFields(encoded, catalogExpressionFields); err != nil {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var wire catalogExpressionWire
	if err := decoder.Decode(&wire); err != nil {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	return buildCatalogExpression(wire)
}

func buildCatalogExpression(wire catalogExpressionWire) (CatalogExpression, error) {
	if !catalogUnitPattern.MatchString(wire.UsageUnit) || !catalogUnitPattern.MatchString(wire.BaseUnit) ||
		len(wire.Tiers) == 0 || len(wire.Tiers) > 128 {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	conversion, err := catalogDecimal(json.Number(wire.Conversion))
	if err != nil || conversion.Sign() <= 0 {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	if wire.UsageUnit == wire.BaseUnit && conversion.Cmp(big.NewRat(1, 1)) != 0 {
		return CatalogExpression{}, ErrInvalidCatalogExpression
	}
	// Display quantity is not a price multiplier. Validate it if present but
	// never apply it to the calculation (e.g. a displayed price per 1000 calls).
	if len(wire.DisplayQuantity) != 0 {
		display, displayErr := catalogDecimal(json.Number(wire.DisplayQuantity))
		if displayErr != nil || display.Sign() <= 0 {
			return CatalogExpression{}, ErrInvalidCatalogExpression
		}
	}
	maximum, err := maximumCatalogTier(wire.Tiers)
	if err != nil {
		return CatalogExpression{}, err
	}
	return CatalogExpression{usageUnit: wire.UsageUnit, baseUnit: wire.BaseUnit,
		conversion: conversion, maximumNanos: maximum}, nil
}

func maximumCatalogTier(tiers []catalogTierWire) (*big.Int, error) {
	maximum := new(big.Int)
	var previous *big.Rat
	for _, tier := range tiers {
		// Protobuf JSON can omit zero-valued startUsageAmount and Money fields.
		startText := json.Number(tier.Start)
		if startText == "" {
			startText = "0"
		}
		start, err := catalogDecimal(startText)
		if err != nil || (previous != nil && start.Cmp(previous) <= 0) {
			return nil, ErrInvalidCatalogExpression
		}
		previous = start
		price, err := catalogMoneyNanos(tier)
		if err != nil {
			return nil, err
		}
		if price.Cmp(maximum) > 0 {
			maximum.Set(price)
		}
	}
	return maximum, nil
}

func catalogMoneyNanos(tier catalogTierWire) (*big.Int, error) {
	price := tier.Price
	if price.Currency != "USD" || price.Nanos < 0 || price.Nanos >= 1_000_000_000 {
		return nil, ErrInvalidCatalogExpression
	}
	units := int64(0)
	if price.Units != "" {
		var err error
		units, err = strconv.ParseInt(price.Units, 10, 64)
		if err != nil || units < 0 || strconv.FormatInt(units, 10) != price.Units {
			return nil, ErrInvalidCatalogExpression
		}
	}
	amount := new(big.Int).Mul(big.NewInt(units), big.NewInt(1_000_000_000))
	return amount.Add(amount, big.NewInt(price.Nanos)), nil
}

// ConservativeMicros rounds the selected SKU's cost upward to micro-USD. The
// unit must exactly match usageUnit or baseUnit; no month/hour, GB/GiB, or other
// conversion is inferred. Catalog baseUnitConversionFactor is applied exactly.
// Callers must sum independently rounded components with overflow checks.
func (expression CatalogExpression) ConservativeMicros(quantity json.Number, unit string) (int64, error) {
	if expression.conversion == nil || expression.maximumNanos == nil {
		return 0, ErrInvalidCatalogExpression
	}
	amount, err := catalogDecimal(quantity)
	if err != nil {
		return 0, err
	}
	switch unit {
	case expression.usageUnit:
	case expression.baseUnit:
		amount.Quo(amount, expression.conversion)
	default:
		return 0, ErrInvalidCatalogExpression
	}
	amount.Mul(amount, new(big.Rat).SetInt(expression.maximumNanos))
	amount.Quo(amount, big.NewRat(1000, 1))
	micros, remainder := new(big.Int).QuoRem(amount.Num(), amount.Denom(), new(big.Int))
	if remainder.Sign() != 0 {
		micros.Add(micros, big.NewInt(1))
	}
	if !micros.IsInt64() {
		return 0, ErrUnrepresentableCost
	}
	return micros.Int64(), nil
}

func catalogDecimal(value json.Number) (*big.Rat, error) {
	text := value.String()
	if len(text) == 0 || len(text) > 64 || !json.Valid([]byte(text)) {
		return nil, ErrInvalidCatalogExpression
	}
	if index := strings.IndexAny(text, "eE"); index >= 0 {
		exponent, err := strconv.ParseInt(text[index+1:], 10, 64)
		if err != nil || exponent < -64 || exponent > 64 {
			return nil, ErrInvalidCatalogExpression
		}
	}
	amount, ok := new(big.Rat).SetString(text)
	if !ok || amount.Sign() < 0 {
		return nil, ErrInvalidCatalogExpression
	}
	return amount, nil
}
