// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrInvalidCatalog = errors.New("invalid or incomplete pricing catalog")
var catalogLocationPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var catalogIDPattern = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$`)

// CatalogPage records the token actually sent and the corresponding response.
// ObservedAt is the UTC acquisition time supplied by the provider reader.
// That reader must supply every page, without filtering or truncation.
// Parsing supplied bytes alone does not attest that any provider read occurred.
type CatalogPage struct {
	RequestedToken string
	ObservedAt     time.Time
	Response       []byte
}

// CatalogCategory is an exact selection constraint, not a fuzzy description
// search. In particular, on-demand rates must never match commitment pricing.
type CatalogCategory struct {
	ServiceDisplayName string `json:"serviceDisplayName"`
	ResourceFamily     string `json:"resourceFamily"`
	ResourceGroup      string `json:"resourceGroup"`
	UsageType          string `json:"usageType"`
}

type catalogSKUWire struct {
	Name        string               `json:"name"`
	ID          string               `json:"skuId"`
	Description string               `json:"description"`
	Category    CatalogCategory      `json:"category"`
	Regions     []string             `json:"serviceRegions"`
	Pricing     []catalogPricingWire `json:"pricingInfo"`
	Provider    string               `json:"serviceProviderName"`
	Geography   struct {
		Type    string   `json:"type"`
		Regions []string `json:"regions"`
	} `json:"geoTaxonomy"`
}

type catalogPricingWire struct {
	Effective   string          `json:"effectiveTime"`
	Summary     string          `json:"summary"`
	Expression  json.RawMessage `json:"pricingExpression"`
	Conversion  json.RawMessage `json:"currencyConversionRate"`
	Aggregation *struct {
		Level    string `json:"aggregationLevel"`
		Interval string `json:"aggregationInterval"`
		Count    int64  `json:"aggregationCount"`
	} `json:"aggregationInfo,omitempty"`
}

type catalogEntry struct {
	wire       catalogSKUWire
	encoded    []byte
	observedAt time.Time
}

// Catalog is a detached, structurally validated complete set of catalog pages
// for one service. Select additionally validates the chosen SKU's semantics.
type Catalog struct {
	entries                         map[string]catalogEntry
	firstObservedAt, lastObservedAt time.Time
}

// CatalogQuote binds the calculation to the exact selected SKU bytes and time.
// It is not an executable approval or a provider observation. The provider
// reader must separately bind credential scope and actual acquisition times.
type CatalogQuote struct {
	expression CatalogExpression
	name       string
	effective  time.Time
	revision   string
	encoded    []byte
}

func (quote CatalogQuote) SKUName() string          { return quote.name }
func (quote CatalogQuote) EffectiveTime() time.Time { return quote.effective }
func (quote CatalogQuote) Revision() string         { return quote.revision }
func (quote CatalogQuote) JSON() []byte             { return bytes.Clone(quote.encoded) }
func (quote CatalogQuote) ConservativeMicros(quantity json.Number, unit string) (int64, error) {
	return quote.expression.ConservativeMicros(quantity, unit)
}

func catalogFields() map[string]struct{} {
	fields := map[string]struct{}{
		"skus": {}, "nextPageToken": {}, "name": {}, "skuId": {}, "description": {},
		"category": {}, "serviceDisplayName": {}, "resourceFamily": {}, "resourceGroup": {}, "usageType": {},
		"serviceRegions": {}, "pricingInfo": {}, "serviceProviderName": {}, "geoTaxonomy": {}, "type": {}, "regions": {},
		"effectiveTime": {}, "summary": {}, "pricingExpression": {}, "currencyConversionRate": {},
		"aggregationInfo": {}, "aggregationLevel": {}, "aggregationInterval": {}, "aggregationCount": {},
	}
	for field := range catalogExpressionFields {
		fields[field] = struct{}{}
	}
	return fields
}

func decodeCatalog(data []byte, target any) error {
	if len(data) == 0 || len(data) > 16<<20 || !utf8.Valid(data) || !json.Valid(data) {
		return ErrInvalidCatalog
	}
	if err := rejectDuplicateKeysForFields(data, catalogFields()); err != nil {
		return ErrInvalidCatalog
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return ErrInvalidCatalog
	}
	return nil
}

// ParseCatalog validates token continuity, terminal pagination and unique SKU
// identities. A missing final page, token loop or duplicate is never a partial
// success. Only the latest-price (no historical time range) shape is supported
// by Select. Limits bound memory use; exceeding them is an explicit refusal.
func ParseCatalog(service string, pages []CatalogPage) (Catalog, error) {
	if !strings.HasPrefix(service, "services/") || !catalogIDPattern.MatchString(strings.TrimPrefix(service, "services/")) || len(pages) == 0 || len(pages) > 128 {
		return Catalog{}, ErrInvalidCatalog
	}
	entries := make(map[string]catalogEntry)
	tokens := map[string]bool{}
	next := ""
	total := 0
	var firstObservedAt, lastObservedAt time.Time
	for index, page := range pages {
		_, offset := page.ObservedAt.Zone()
		if page.ObservedAt.IsZero() || offset != 0 || page.ObservedAt.Before(lastObservedAt) {
			return Catalog{}, ErrInvalidCatalog
		}
		if index == 0 {
			firstObservedAt = page.ObservedAt
		}
		lastObservedAt = page.ObservedAt
		if !lastObservedAt.Before(firstObservedAt.Add(observation.MaxPricingEvidenceLifetime)) {
			return Catalog{}, ErrInvalidCatalog
		}
		total += len(page.Response)
		if total > 128<<20 || page.RequestedToken != next || tokens[page.RequestedToken] || (index > 0 && next == "") {
			return Catalog{}, ErrInvalidCatalog
		}
		tokens[page.RequestedToken] = true
		var wire struct {
			SKUs []json.RawMessage `json:"skus"`
			Next string            `json:"nextPageToken"`
		}
		if decodeCatalog(page.Response, &wire) != nil || len(wire.Next) > 4096 || strings.IndexFunc(wire.Next, unicode.IsControl) >= 0 {
			return Catalog{}, ErrInvalidCatalog
		}
		for _, raw := range wire.SKUs {
			var sku catalogSKUWire
			if decodeCatalog(raw, &sku) != nil || !catalogIDPattern.MatchString(sku.ID) || sku.Name != service+"/skus/"+sku.ID || sku.Provider == "" || len(sku.Provider) > 256 || sku.Provider != strings.TrimSpace(sku.Provider) || strings.IndexFunc(sku.Provider, unicode.IsControl) >= 0 {
				return Catalog{}, ErrInvalidCatalog
			}
			if _, exists := entries[sku.Name]; exists {
				return Catalog{}, ErrInvalidCatalog
			}
			entries[sku.Name] = catalogEntry{wire: sku, encoded: bytes.Clone(raw), observedAt: page.ObservedAt}
			if len(entries) > 200000 {
				return Catalog{}, ErrInvalidCatalog
			}
		}
		next = wire.Next
	}
	if next != "" {
		return Catalog{}, ErrInvalidCatalog
	}
	return Catalog{entries: entries, firstObservedAt: firstObservedAt, lastObservedAt: lastObservedAt}, nil
}

// Select requires an exact SKU identity, region and category. It refuses stale
// observations, future-effective prices, and historical timelines. Freshness
// belongs to the actual latest-price read, not to effectiveTime: live catalog
// responses can retain an older effectiveTime for an unchanged price. The
// provider reader must attest to an unfiltered request without a time range.
func (catalog Catalog) Select(name, region string, category CatalogCategory, at time.Time) (CatalogQuote, error) {
	entry, ok := catalog.entries[name]
	if !ok || entry.wire.Provider != "Google" || at.IsZero() || at.Before(catalog.lastObservedAt) || !at.Before(catalog.firstObservedAt.Add(observation.MaxPricingEvidenceLifetime)) || !regionPattern.MatchString(region) || !validCatalogCategory(category) || entry.wire.Category != category || !catalogRegionMatches(entry.wire, region) || len(entry.wire.Pricing) != 1 {
		return CatalogQuote{}, ErrInvalidCatalog
	}
	price := entry.wire.Pricing[0]
	effective, err := time.Parse(time.RFC3339Nano, price.Effective)
	if err != nil || !strings.HasSuffix(price.Effective, "Z") || effective.After(entry.observedAt) {
		return CatalogQuote{}, ErrInvalidCatalog
	}
	// USD prices must not carry an unexplained currency conversion. Omission
	// has the documented default of one; non-USD Money is rejected separately.
	if len(price.Conversion) != 0 {
		conversion, err := catalogDecimal(json.Number(price.Conversion))
		if err != nil || conversion.Cmp(big.NewRat(1, 1)) != 0 {
			return CatalogQuote{}, ErrInvalidCatalog
		}
	}
	if !validCatalogAggregation(price) {
		return CatalogQuote{}, ErrInvalidCatalog
	}
	expression, err := ParseCatalogExpression(price.Expression)
	if err != nil {
		return CatalogQuote{}, err
	}
	hash := sha256.Sum256(entry.encoded)
	return CatalogQuote{expression: expression, name: name, effective: effective, revision: hex.EncodeToString(hash[:]), encoded: bytes.Clone(entry.encoded)}, nil
}

func validCatalogCategory(category CatalogCategory) bool {
	for _, value := range []string{category.ServiceDisplayName, category.ResourceFamily, category.ResourceGroup, category.UsageType} {
		if value == "" || len(value) > 256 || value != strings.TrimSpace(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func catalogRegionMatches(sku catalogSKUWire, region string) bool {
	geo := sku.Geography
	if !uniqueCatalogLocations(sku.Regions) || !uniqueCatalogLocations(geo.Regions) {
		return false
	}
	// Live Cloud Storage inter-region transfer tariffs omit geoTaxonomy while
	// explicitly declaring serviceRegions=["global"]. Accept only this exact
	// product shape; route applicability is checked by the transfer selector.
	if geo.Type == "" && len(geo.Regions) == 0 && len(sku.Regions) == 1 && sku.Regions[0] == "global" &&
		sku.Category == (CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"}) {
		return true
	}
	if geo.Type == "GLOBAL" {
		// Live global SKUs may enumerate specific locations as well as "global".
		// Respect an explicit availability list rather than inferring region aliases.
		return len(geo.Regions) == 0 && (len(sku.Regions) == 0 || slices.Contains(sku.Regions, "global") || slices.Contains(sku.Regions, region))
	}
	if geo.Type != "REGIONAL" && geo.Type != "MULTI_REGIONAL" {
		return false
	}
	if geo.Type == "REGIONAL" && len(geo.Regions) != 1 {
		return false
	}
	globalTransfer := len(sku.Regions) == 1 && sku.Regions[0] == "global" && sku.Category == (CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"})
	return slices.Contains(geo.Regions, region) && (slices.Contains(sku.Regions, region) || globalTransfer)
}

func uniqueCatalogLocations(locations []string) bool {
	seen := map[string]bool{}
	for _, location := range locations {
		if !catalogLocationPattern.MatchString(location) || seen[location] {
			return false
		}
		seen[location] = true
	}
	return true
}

func validCatalogAggregation(price catalogPricingWire) bool {
	if price.Aggregation == nil {
		return true
	}
	aggregation := price.Aggregation
	return (aggregation.Level == "ACCOUNT" || aggregation.Level == "PROJECT") &&
		(aggregation.Interval == "DAILY" || aggregation.Interval == "MONTHLY") &&
		aggregation.Count > 0 && aggregation.Count <= 2147483647
}
