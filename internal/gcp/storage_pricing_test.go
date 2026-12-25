// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"testing"
)

func TestRegionalStorageRequiresCorrectProviderCatalog(t *testing.T) {
	catalog, at := componentCatalog(t)
	for _, c := range []PricingCatalog{catalog, {}} {
		if _, err := c.SelectRegionalStandardStorage(pricing.RegionalStandardCapacity, at); err == nil {
			t.Fatal("missing or compute catalog accepted as storage")
		}
	}
}
