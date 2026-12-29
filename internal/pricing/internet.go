// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"math/big"
	"slices"
	"strings"
	"time"
)

// PremiumInternetDestinations returns the closed destination tariff set used
// to conservatively price an explicit aggregate outbound-byte forecast. It is
// not a list of client locations and must never classify traffic by IP prefix.
// The catalog's serviceRegions determines the source; no regional rate is
// borrowed from a neighboring location. Legacy APAC/Apac/Emea aliases are not
// substitutes for the specific destination tariffs.
// https://cloud.google.com/vpc/network-pricing#internet_data_transfer_rates
func PremiumInternetDestinations() []string {
	return []string{"Africa", "Americas", "Apac(Excluding Korea and Indonesia)", "Australia", "Central America", "China", "EMEA", "Eastern Europe", "India", "Indonesia", "Middle East", "South America", "South Korea", "Western Europe"}
}

// SelectPremiumInternetDestinations requires every current destination tariff,
// including at zero usage. The caller can take the maximum conservative charge
// for its total bytes across these quotes, without guessing a destination mix.
// Standard Tier, VPN, CDN, ingress and inter-region routes are separate products.
func (c Catalog) SelectPremiumInternetDestinations(region string, at time.Time) ([]CatalogQuote, error) {
	category := CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: "Network", ResourceGroup: "PremiumInternetEgress", UsageType: "OnDemand"}
	names := map[string]string{}
	source := ""
	for name, entry := range c.entries {
		s := entry.wire
		if !strings.HasPrefix(name, ComputeCatalogService+"/skus/") || s.Provider != "Google" || s.Category != category || !slices.Contains(s.Regions, region) || s.Geography.Type == "GLOBAL" || !catalogRegionMatches(s, region) {
			continue
		}
		remainder, ok := strings.CutPrefix(s.Description, "Network Internet Data Transfer Out from ")
		origin, destination, split := strings.Cut(remainder, " to ")
		if !ok || !split || origin == "" {
			return nil, ErrInvalidCatalog
		}
		// The broad legacy APAC meter has no current rate in the live catalog.
		// Never use these aliases to fill a missing specific destination.
		if destination == "APAC" || destination == "Apac" || destination == "Emea" {
			continue
		}
		known := false
		for _, d := range PremiumInternetDestinations() {
			if d == destination {
				known = true
				break
			}
		}
		if !known || names[destination] != "" || (source != "" && source != origin) {
			return nil, ErrInvalidCatalog
		}
		source = origin
		names[destination] = name
	}
	var quotes []CatalogQuote
	for _, destination := range PremiumInternetDestinations() {
		name := names[destination]
		if name == "" {
			return nil, ErrUnpricedSelection
		}
		q, err := c.Select(name, region, category, at)
		if err != nil {
			return nil, err
		}
		if q.expression.usageUnit != "GiBy" || q.expression.baseUnit != "By" || q.expression.conversion.Cmp(big.NewRat(1<<30, 1)) != 0 {
			return nil, ErrInvalidCatalogExpression
		}
		quotes = append(quotes, q)
	}
	return quotes, nil
}
