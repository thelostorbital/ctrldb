// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"strings"
	"time"
)

// ComputeCatalogService is Google's public Compute Engine billing catalog ID,
// not a deployment project or billing account. Rates are always read live.
const ComputeCatalogService = "services/6F81-5844-456A"

type InfrastructureProduct string

const (
	E2Core            InfrastructureProduct = "e2-core"
	E2Memory          InfrastructureProduct = "e2-memory"
	ZonalBalancedDisk InfrastructureProduct = "pd-balanced-zonal"
	ZonalSSDDisk      InfrastructureProduct = "pd-ssd-zonal"
	ZonalStandardDisk InfrastructureProduct = "pd-standard-zonal"
)

type infrastructureProfile struct {
	category            CatalogCategory
	description         string
	prefix              bool
	usageUnit, baseUnit string
}

func infrastructureRateProfile(product InfrastructureProduct) (infrastructureProfile, bool) {
	profile := infrastructureProfile{category: CatalogCategory{ServiceDisplayName: "Compute Engine", UsageType: "OnDemand"}}
	switch product {
	case E2Core:
		profile.category.ResourceFamily = "Compute"
		profile.category.ResourceGroup = "CPU"
		profile.description = "E2 Instance Core running in "
		profile.prefix = true
		profile.usageUnit = "h"
		profile.baseUnit = "s"
	case E2Memory:
		profile.category.ResourceFamily = "Compute"
		profile.category.ResourceGroup = "RAM"
		profile.description = "E2 Instance Ram running in "
		profile.prefix = true
		profile.usageUnit = "GiBy.h"
		profile.baseUnit = "By.s"
	case ZonalBalancedDisk, ZonalSSDDisk, ZonalStandardDisk:
		profile.category.ResourceFamily = "Storage"
		profile.category.ResourceGroup = "SSD"
		profile.usageUnit = "GiBy.mo"
		profile.baseUnit = "By.s"
		switch product {
		case ZonalBalancedDisk:
			profile.description = "Balanced PD Capacity"
		case ZonalSSDDisk:
			profile.description = "SSD backed PD Capacity"
		case ZonalStandardDisk:
			profile.description = "Storage PD Capacity"
			profile.category.ResourceGroup = "PDStandard"
		}
	default:
		return infrastructureProfile{}, false
	}
	return profile, true
}

// SelectInfrastructure resolves one supported product in the requested region
// from the complete Compute Engine catalog. This closed mapping uses documented
// machine-readable category fields and provider-observed product descriptions;
// it does not rank approximate matches, infer region aliases or select prices
// from other services, spot/commitment/custom hardware or regional disks.
// A changed or ambiguous catalog profile is refused for review, never guessed.
// E2 resource rates are not a bundled shared-core machine price.
func (catalog Catalog) SelectInfrastructure(product InfrastructureProduct, region string, at time.Time) (CatalogQuote, error) {
	profile, ok := infrastructureRateProfile(product)
	if !ok {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	selected := ""
	for name, entry := range catalog.entries {
		sku := entry.wire
		if !strings.HasPrefix(name, ComputeCatalogService+"/skus/") || sku.Provider != "Google" || sku.Category != profile.category || !catalogRegionMatches(sku, region) {
			continue
		}
		matches := profile.matchesDescription(sku.Description)
		if !matches {
			continue
		}
		if selected != "" {
			return CatalogQuote{}, ErrInvalidCatalog
		}
		selected = name
	}
	if selected == "" {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	quote, err := catalog.Select(selected, region, profile.category, at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if quote.expression.usageUnit != profile.usageUnit || quote.expression.baseUnit != profile.baseUnit {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return quote, nil
}

func (profile infrastructureProfile) matchesDescription(description string) bool {
	if profile.prefix {
		return strings.HasPrefix(description, profile.description) && len(description) > len(profile.description)
	}
	if description == profile.description {
		return true
	}
	// Provider-observed regional disk descriptions retain the exact product
	// stem and add " in <location>". Region identity comes from catalog metadata,
	// never from interpreting this human-readable location suffix.
	prefix := profile.description + " in "
	return strings.HasPrefix(description, prefix) && len(description) > len(prefix)
}
