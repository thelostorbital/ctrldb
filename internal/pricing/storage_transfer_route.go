// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import "time"

// storageTariffArea maps documented regional locations to transfer tariff areas.
// It is not an availability list: current capacity SKUs must also cover both
// endpoints. Unknown regions fail closed instead of inheriting a prefix's rate.
// References: https://cloud.google.com/storage/pricing#network-pricing and
// https://cloud.google.com/storage/docs/locations (reviewed 2026-09-21).
// Mexico is deliberately unresolved: the published location grouping alone
// does not establish Northern America versus Latin America tariff membership.
func storageTariffArea(region string) (StorageTransferArea, error) {
	switch region {
	case "us-central1", "us-east1", "us-east4", "us-east5", "us-east7", "us-south1", "us-west1", "us-west2", "us-west3", "us-west4", "us-west8", "northamerica-northeast1", "northamerica-northeast2":
		return StorageNorthernAmerica, nil
	case "europe-central2", "europe-north1", "europe-north2", "europe-southwest1", "europe-west1", "europe-west2", "europe-west3", "europe-west4", "europe-west6", "europe-west8", "europe-west9", "europe-west10", "europe-west12":
		return StorageEurope, nil
	case "asia-east1", "asia-east2", "asia-northeast1", "asia-northeast2", "asia-northeast3", "asia-south1", "asia-south2", "asia-southeast1", "asia-southeast3", "asia-southeast4":
		return StorageAsia, nil
	case "asia-southeast2":
		return StorageIndonesia, nil
	case "australia-southeast1", "australia-southeast2":
		return StorageOceania, nil
	case "me-central1", "me-central2", "me-west1":
		return StorageMiddleEast, nil
	case "southamerica-east1", "southamerica-west1":
		return StorageLatinAmerica, nil
	case "africa-south1":
		return StorageAfrica, nil
	default:
		return "", ErrUnpricedSelection
	}
}

// SelectRegionalStorageCopy derives the tariff from exact distinct regional
// endpoints and requires both to have current regional STANDARD capacity prices.
// It does not infer same-region free transfer, price internet traffic, or prove
// deployment protection. A tariff area's equality is not a free-transfer rule.
func (catalog Catalog) SelectRegionalStorageCopy(sourceRegion, destinationRegion string, at time.Time) (CatalogQuote, error) {
	if sourceRegion == destinationRegion {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	source, err := storageTariffArea(sourceRegion)
	if err != nil {
		return CatalogQuote{}, err
	}
	destination, err := storageTariffArea(destinationRegion)
	if err != nil {
		return CatalogQuote{}, err
	}
	for _, region := range []string{sourceRegion, destinationRegion} {
		if _, err := catalog.SelectRegionalStandardStorage(RegionalStandardCapacity, region, at); err != nil {
			return CatalogQuote{}, err
		}
	}
	return catalog.SelectInterRegionalStorageTransfer(source, destination, sourceRegion, at)
}
