// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"math/big"
	"strings"
	"time"
)

// StorageCatalogService identifies the public Google Cloud Storage catalog.
const StorageCatalogService = "services/95FF-2EF5-5EA1"

type RegionalStorageProduct string

const (
	RegionalStandardCapacity RegionalStorageProduct = "regional-standard-capacity"
	RegionalStandardClassA   RegionalStorageProduct = "regional-standard-class-a"
	RegionalStandardClassB   RegionalStorageProduct = "regional-standard-class-b"
)

// SelectRegionalStandardStorage selects rates for flat-namespace regional
// STANDARD buckets without Autoclass. Capacity applies to all billed versions,
// including noncurrent and soft-deleted data. It excludes transfer, replication,
// tagging, and objects transitioned to another class. Callers must prove bucket
// configuration and supply quantities; this rate is not a complete estimate.
func (catalog Catalog) SelectRegionalStandardStorage(product RegionalStorageProduct, region string, at time.Time) (CatalogQuote, error) {
	category := CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", UsageType: "OnDemand"}
	description, unit, base := "", "count", "count"
	switch product {
	case RegionalStandardCapacity:
		category.ResourceGroup = "RegionalStorage"
		description = "Standard Storage "
		unit = "GiBy.mo"
		base = "By.s"
	case RegionalStandardClassA:
		category.ResourceGroup = "RegionalOps"
		description = "Regional Standard Class A Operations"
	case RegionalStandardClassB:
		category.ResourceGroup = "RegionalOps"
		description = "Regional Standard Class B Operations"
	default:
		return CatalogQuote{}, ErrUnpricedSelection
	}
	selected := ""
	for name, entry := range catalog.entries {
		sku := entry.wire
		if !strings.HasPrefix(name, StorageCatalogService+"/skus/") || sku.Provider != "Google" || sku.Category != category || !catalogRegionMatches(sku, region) {
			continue
		}
		if product == RegionalStandardCapacity {
			// MULTI_REGIONAL can mean one regional rate shared by several regions;
			// RegionalStorage category distinguishes it from a multi/dual-region bucket.
			if sku.Geography.Type == "GLOBAL" || !strings.HasPrefix(sku.Description, description) || len(sku.Description) == len(description) || strings.Contains(sku.Description, "Dual-region") {
				continue
			}
		} else if sku.Description != description {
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
	quote, err := catalog.Select(selected, region, category, at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if quote.expression.usageUnit != unit || quote.expression.baseUnit != base || (unit == "count" && quote.expression.conversion.Cmp(big.NewRat(1, 1)) != 0) {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return quote, nil
}
