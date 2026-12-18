// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"math/big"
	"slices"
	"strings"
	"time"
)

// RegionalComputeTransferQuotes keeps both provider endpoint records. Some
// serviceRegions lists contain both ends, so they alone cannot identify a
// direction. The egress geography must cover the source and the paired ingress
// geography must cover the destination. No city/continent aliases are guessed.
// These detached tariffs do not attest to actual routing or project ownership.
type RegionalComputeTransferQuotes struct {
	Outbound CatalogQuote
	Inbound  CatalogQuote
}

// SelectRegionalComputeTransfer resolves one directed inter-region route from
// the complete catalog. Same-region traffic requires its separate inter-zone
// tariff or proof of a documented free route. VPN, Internet, Storage and other
// service transfers are not interchangeable with this Compute route.
// https://cloud.google.com/vpc/network-pricing#inter-region_data_transfer
func (c Catalog) SelectRegionalComputeTransfer(source, destination string, at time.Time) (RegionalComputeTransferQuotes, error) {
	fail := func() (RegionalComputeTransferQuotes, error) {
		return RegionalComputeTransferQuotes{}, ErrUnpricedSelection
	}
	if source == destination || source == "global" || destination == "global" || !catalogLocationPattern.MatchString(source) || !catalogLocationPattern.MatchString(destination) {
		return fail()
	}
	category := CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"}
	inboundCategory := category
	inboundCategory.ResourceGroup = "InterregionIngress"
	inbound := map[string]string{}
	for name, entry := range c.entries {
		s := entry.wire
		if !strings.HasPrefix(name, ComputeCatalogService+"/skus/") || s.Provider != "Google" || s.Category != inboundCategory || !computeTransferEndpoint(s, destination) {
			continue
		}
		route, ok := strings.CutPrefix(s.Description, "Network Inter Region Data Transfer In from ")
		if !ok || !validComputeTransferRoute(route) {
			return RegionalComputeTransferQuotes{}, ErrInvalidCatalog
		}
		if inbound[route] != "" {
			return RegionalComputeTransferQuotes{}, ErrInvalidCatalog
		}
		inbound[route] = name
	}
	var chosen RegionalComputeTransferQuotes
	for name, entry := range c.entries {
		s := entry.wire
		if !strings.HasPrefix(name, ComputeCatalogService+"/skus/") || s.Provider != "Google" || s.Category != category || !computeTransferEndpoint(s, source) {
			continue
		}
		route, ok := strings.CutPrefix(s.Description, "Network Inter Region Data Transfer Out from ")
		if !ok || !validComputeTransferRoute(route) {
			return RegionalComputeTransferQuotes{}, ErrInvalidCatalog
		}
		partner := inbound[route]
		if partner == "" {
			continue
		}
		if chosen.Outbound.SKUName() != "" {
			return RegionalComputeTransferQuotes{}, ErrInvalidCatalog
		}
		out, err := c.Select(name, source, category, at)
		if err != nil {
			return RegionalComputeTransferQuotes{}, err
		}
		in, err := c.Select(partner, destination, inboundCategory, at)
		if err != nil {
			return RegionalComputeTransferQuotes{}, err
		}
		if !computeTransferByteUnit(out) || !computeTransferByteUnit(in) {
			return RegionalComputeTransferQuotes{}, ErrInvalidCatalogExpression
		}
		chosen = RegionalComputeTransferQuotes{Outbound: out, Inbound: in}
	}
	if chosen.Outbound.SKUName() == "" {
		return fail()
	}
	return chosen, nil
}
func computeTransferEndpoint(s catalogSKUWire, region string) bool {
	return s.Geography.Type != "GLOBAL" && slices.Contains(s.Geography.Regions, region) && slices.Contains(s.Regions, region) && catalogRegionMatches(s, region)
}
func validComputeTransferRoute(route string) bool {
	source, destination, ok := strings.Cut(route, " to ")
	return ok && source != "" && destination != "" && strings.TrimSpace(source) == source && strings.TrimSpace(destination) == destination && !strings.Contains(destination, " to ")
}
func computeTransferByteUnit(q CatalogQuote) bool {
	return q.expression.usageUnit == "GiBy" && q.expression.baseUnit == "By" && q.expression.conversion.Cmp(big.NewRat(1<<30, 1)) == 0
}

// SelectComputeInterzone prices charged bytes crossing zones within one region.
// It does not infer that equal regions are free, or that unrelated VPC/external
// address traffic qualifies. The caller must establish the applicable route.
func (c Catalog) SelectComputeInterzone(region string, at time.Time) (CatalogQuote, error) {
	category := CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: "Network", ResourceGroup: "InterzoneEgress", UsageType: "OnDemand"}
	q, err := c.selectGlobalServiceRate(ComputeCatalogService, "Network Inter Zone Data Transfer Out", category, region, "GiBy", "By", at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if !computeTransferByteUnit(q) {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return q, nil
}
