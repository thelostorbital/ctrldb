// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"math/big"
	"strings"
	"time"
)

// StorageTransferArea is a tariff area, not a bucket location. Callers must
// independently establish both endpoint locations and their tariff areas.
type StorageTransferArea string

const (
	StorageNorthernAmerica StorageTransferArea = "Northern America"
	StorageEurope          StorageTransferArea = "Europe"
	StorageAsia            StorageTransferArea = "Asia"
	StorageIndonesia       StorageTransferArea = "Indonesia"
	StorageOceania         StorageTransferArea = "Oceania"
	StorageMiddleEast      StorageTransferArea = "Middle East"
	StorageLatinAmerica    StorageTransferArea = "Latin America"
	StorageAfrica          StorageTransferArea = "Africa"
)

func validStorageTransferArea(area StorageTransferArea) bool {
	switch area {
	case StorageNorthernAmerica, StorageEurope, StorageAsia, StorageIndonesia, StorageOceania, StorageMiddleEast, StorageLatinAmerica, StorageAfrica:
		return true
	default:
		return false
	}
}

// SelectInterRegionalStorageTransfer selects the byte tariff for a move between
// distinct regional buckets. It deliberately excludes dual/multi-region internal
// replication, Turbo replication, Rapid Cache and internet transfer. Same-region
// exemptions are not inferred from equal tariff areas. SourceRegion scopes the
// catalog quote; this function does not prove the requested route's geography.
// See https://cloud.google.com/storage/pricing#network-pricing and
// https://cloud.google.com/storage-transfer/pricing.
func (catalog Catalog) SelectInterRegionalStorageTransfer(source, destination StorageTransferArea, sourceRegion string, at time.Time) (CatalogQuote, error) {
	if !validStorageTransferArea(source) || !validStorageTransferArea(destination) {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	category := CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"}
	descriptions := map[string]bool{}
	if source == destination {
		descriptions["Network Data Transfer GCP Inter Region within "+string(source)] = true
	} else {
		descriptions["GCP Storage Data Transfer between "+string(source)+" and "+string(destination)] = true
		descriptions["GCP Storage Data Transfer between "+string(destination)+" and "+string(source)] = true
		// The provider uses both spellings in its public catalog.
		for d := range descriptions {
			descriptions[strings.ReplaceAll(d, "Northern America", "North America")] = true
		}
	}
	selected := ""
	for name, entry := range catalog.entries {
		sku := entry.wire
		if !strings.HasPrefix(name, StorageCatalogService+"/skus/") || sku.Provider != "Google" || sku.Category != category || !descriptions[sku.Description] || !catalogRegionMatches(sku, sourceRegion) {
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
	quote, err := catalog.Select(selected, sourceRegion, category, at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if quote.expression.usageUnit != "GiBy" || quote.expression.baseUnit != "By" || quote.expression.conversion.Cmp(big.NewRat(1<<30, 1)) != 0 {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return quote, nil
}
