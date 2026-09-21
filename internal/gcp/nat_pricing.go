// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"time"
)

// SelectPublicNAT retains the original live Networking catalog scope and expiry.
// It provides a component rate, not a complete network or deployment estimate.
func (catalog PricingCatalog) SelectPublicNAT(product pricing.PublicNATProduct, at time.Time) (PricingQuote, error) {
	if !catalog.FreshAt(at) || catalog.request.Service != pricing.NetworkingCatalogService {
		return PricingQuote{}, catalogReadError(ReadFailureInvalid)
	}
	quote, err := catalog.catalog.SelectPublicNAT(product, catalog.request.Region, at)
	if err != nil {
		return PricingQuote{}, catalogReadError(ReadFailureSchema)
	}
	return PricingQuote{quote: quote, catalog: catalog}, nil
}
