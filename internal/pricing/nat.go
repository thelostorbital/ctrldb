// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import "time"

// NetworkingCatalogService is the public Google Networking catalog, not an
// environment identifier. SKU identities are published at
// https://cloud.google.com/nat/pricing#sku_groups_-_nat_gateway .
const NetworkingCatalogService = "services/E505-1604-58F8"

type PublicNATProduct string

const (
	PublicNATGateway PublicNATProduct = "public-nat-assigned-vm-time"
	PublicNATIP      PublicNATProduct = "public-nat-ip-time"
	PublicNATData    PublicNATProduct = "public-nat-processed-data"
)

type natProfile struct{ id, description, usageUnit, baseUnit string }

func publicNATProfile(product PublicNATProduct) (natProfile, bool) {
	switch product {
	case PublicNATGateway:
		return natProfile{"32E2-4EFC-EF9F", "Networking Cloud Nat Gateway Uptime", "h", "s"}, true
	case PublicNATIP:
		return natProfile{"8515-9425-D2CE", "Networking Cloud NAT IP Usage", "h", "s"}, true
	case PublicNATData:
		return natProfile{"015F-5732-FFF0", "Networking Cloud Nat Data Processing", "GiBy", "By"}, true
	default:
		return natProfile{}, false
	}
}

// SelectPublicNAT resolves an exact published public-NAT SKU with current
// category, description and units. Gateway usage is assigned-VM time, not
// gateway time. The caller must account for the provider's per-gateway cap;
// this function does not infer assigned VMs, allocated IPs or traffic volumes.
// Data processing excludes outbound transfer charges and logging.
func (catalog Catalog) SelectPublicNAT(product PublicNATProduct, region string, at time.Time) (CatalogQuote, error) {
	profile, ok := publicNATProfile(product)
	if !ok {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	name := NetworkingCatalogService + "/skus/" + profile.id
	entry, ok := catalog.entries[name]
	if !ok || entry.wire.Description != profile.description {
		return CatalogQuote{}, ErrUnpricedSelection
	}
	quote, err := catalog.Select(name, region, CatalogCategory{ServiceDisplayName: "Networking", ResourceFamily: "Network", ResourceGroup: "Nat", UsageType: "OnDemand"}, at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if quote.expression.usageUnit != profile.usageUnit || quote.expression.baseUnit != profile.baseUnit {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return quote, nil
}
