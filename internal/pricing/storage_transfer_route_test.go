// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"testing"
)

func TestStorageCopyDerivesRouteAndRequiresBothRegionalPrices(t *testing.T) {
	capacity := storageSKU(t, RegionalStandardCapacity)
	transfer := transferSKU(t, "Network Data Transfer GCP Inter Region within Northern America")
	transfer["skuId"] = "DDDD-EEEE-FFFF"
	transfer["name"] = StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
	c := storageCatalog(t, capacity, transfer)
	q, err := c.SelectRegionalStorageCopy("us-central1", "us-east1", catalogNow)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := q.ConservativeMicros(json.Number("1073741824"), "By"); err != nil || amount != 1000000 {
		t.Fatal("same area incorrectly treated as free", amount, err)
	}
	for _, pair := range [][2]string{{"us-central1", "us-central1"}, {"us-central1", "us-east4"}, {"us-east4", "us-central1"}, {"us-central1", "asia-south1"}, {"US-CENTRAL1", "us-east1"}, {"us-central1", "northamerica-south1"}, {"us-central99", "us-east1"}} {
		if _, err := c.SelectRegionalStorageCopy(pair[0], pair[1], catalogNow); err == nil {
			t.Fatal("unsupported or unobserved route accepted", pair)
		}
	}
	if _, err := storageCatalog(t, transfer).SelectRegionalStorageCopy("us-central1", "us-east1", catalogNow); err == nil {
		t.Fatal("global tariff substituted for regional availability")
	}
}
func TestStorageTariffAreasKeepSpecialGeographiesSeparate(t *testing.T) {
	for region, expected := range map[string]StorageTransferArea{"asia-southeast1": StorageAsia, "asia-southeast2": StorageIndonesia, "asia-southeast3": StorageAsia, "asia-southeast4": StorageAsia, "northamerica-northeast1": StorageNorthernAmerica, "southamerica-east1": StorageLatinAmerica, "europe-west12": StorageEurope, "me-central2": StorageMiddleEast, "australia-southeast2": StorageOceania, "africa-south1": StorageAfrica} {
		got, err := storageTariffArea(region)
		if err != nil || got != expected {
			t.Fatal(region, got, err)
		}
	}
	for _, region := range []string{"", "us", "nam4", "us-central1-a", "northamerica-south1", "asia-southeast999", " us-central1"} {
		if _, err := storageTariffArea(region); err == nil {
			t.Fatal("unknown tariff geography inferred", region)
		}
	}
}
