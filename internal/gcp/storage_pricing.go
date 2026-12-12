// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"time"
)

// SelectRegionalStandardStorage preserves the current account/project/region
// scope and original expiry of a complete live Storage catalog observation.
func (catalog PricingCatalog) SelectRegionalStandardStorage(product pricing.RegionalStorageProduct, at time.Time) (PricingQuote, error) {
	if !catalog.FreshAt(at) || catalog.request.Service != pricing.StorageCatalogService {
		return PricingQuote{}, catalogReadError(ReadFailureInvalid)
	}
	quote, err := catalog.catalog.SelectRegionalStandardStorage(product, catalog.request.Region, at)
	if err != nil {
		return PricingQuote{}, catalogReadError(ReadFailureSchema)
	}
	return PricingQuote{quote: quote, catalog: catalog}, nil
}
