// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"time"
)

type RegionalArchiveProduct string

const (
	RegionalArchiveCapacity       RegionalArchiveProduct = "regional-archive-capacity"
	RegionalArchiveClassA         RegionalArchiveProduct = "regional-archive-class-a"
	RegionalArchiveClassB         RegionalArchiveProduct = "regional-archive-class-b"
	RegionalArchiveRetrieval      RegionalArchiveProduct = "regional-archive-retrieval"
	RegionalArchiveEarlyDelete    RegionalArchiveProduct = "regional-archive-early-delete"
	ArchiveMinimumDurationSeconds int64                  = 365 * 24 * 60 * 60
)

// SelectRegionalArchiveStorage admits flat regional Archive tariffs only.
// Autoclass, HNS, tagging and dual/multi-region bucket tariffs are excluded.
// Early deletion is a separate SKU and must never match ordinary capacity.
func (c Catalog) SelectRegionalArchiveStorage(p RegionalArchiveProduct, region string, at time.Time) (CatalogQuote, error) {
	category := CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", UsageType: "OnDemand", ResourceGroup: "ArchiveOps"}
	description, unit, base := "", "count", "count"
	switch p {
	case RegionalArchiveClassA:
		description = "Regional Archive Class A Operations"
	case RegionalArchiveClassB:
		description = "Regional Archive Class B Operations"
	case RegionalArchiveRetrieval:
		description, unit, base = "Archive Data Retrieval", "GiBy", "By"
	case RegionalArchiveCapacity, RegionalArchiveEarlyDelete:
		category.ResourceGroup = "ArchiveStorage"
		unit, base = "GiBy.mo", "By.s"
		if p == RegionalArchiveEarlyDelete {
			unit = "GiBy.d"
		}
	default:
		return CatalogQuote{}, ErrUnpricedSelection
	}
	if description != "" {
		return c.selectGlobalServiceRate(StorageCatalogService, description, category, region, unit, base, at)
	}
	selected := ""
	for name, entry := range c.entries {
		s := entry.wire
		if !strings.HasPrefix(name, StorageCatalogService+"/skus/") || s.Provider != "Google" || s.Category != category || !catalogRegionMatches(s, region) {
			continue
		}
		if s.Geography.Type == "GLOBAL" || !strings.HasPrefix(s.Description, "Archive Storage ") || strings.Contains(s.Description, "Dual-region") {
			continue
		}
		early := strings.HasSuffix(s.Description, " (Early Delete)")
		if early != (p == RegionalArchiveEarlyDelete) {
			continue
		}
		location := strings.TrimSuffix(strings.TrimPrefix(s.Description, "Archive Storage "), " (Early Delete)")
		if location == "" || strings.ContainsAny(location, "()") {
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
	q, err := c.Select(selected, region, category, at)
	if err != nil {
		return CatalogQuote{}, err
	}
	if q.expression.usageUnit != unit || q.expression.baseUnit != base {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return q, nil
}

// RegionalArchiveUsage is an explicit constant-capacity interval, not a claim
// that objects expire or that lifecycle transitions occur on an exact day.
// Live/noncurrent/soft-deleted bytes are disjoint, including billed metadata.
// EarlyDeletedBytes describes one cohort with the same remaining billable
// minimum-duration seconds AFTER the soft-delete retention credit, if any.
// That duration is supplied explicitly, never inferred from this interval or
// bucket age. Use separate cohorts when ages differ. No free allowance applies.
// https://cloud.google.com/storage/pricing#minimum-storage-duration
// Operation counts must include applicable lifecycle transitions, copies and
// reads. Retrieval bytes exclude bytes not charged under Google's rules.
// Transfer, Standard storage before transition, tagging and other services are
// separate. This forecast does not authorize object deletion or cap spending.
type RegionalArchiveUsage struct {
	Seconds                     int64 `json:"seconds"`
	LiveBytes                   int64 `json:"liveBytes"`
	NoncurrentBytes             int64 `json:"noncurrentBytes"`
	SoftDeletedBytes            int64 `json:"softDeletedBytes"`
	ClassAOperations            int64 `json:"classAOperations"`
	ClassBOperations            int64 `json:"classBOperations"`
	RetrievalBytes              int64 `json:"retrievalBytes"`
	EarlyDeletedBytes           int64 `json:"earlyDeletedBytes"`
	EarlyDeleteRemainingSeconds int64 `json:"earlyDeleteRemainingSeconds"`
}

func (u RegionalArchiveUsage) BaseQuantity(p RegionalArchiveProduct) (json.Number, string, error) {
	if u.Seconds <= 0 || u.LiveBytes < 0 || u.NoncurrentBytes < 0 || u.SoftDeletedBytes < 0 || u.ClassAOperations < 0 || u.ClassBOperations < 0 || u.RetrievalBytes < 0 || u.EarlyDeletedBytes < 0 || u.EarlyDeleteRemainingSeconds < 0 || u.EarlyDeleteRemainingSeconds > ArchiveMinimumDurationSeconds {
		return "", "", ErrInvalidCatalogExpression
	}
	switch p {
	case RegionalArchiveCapacity:
		n := new(big.Int).Add(big.NewInt(u.LiveBytes), big.NewInt(u.NoncurrentBytes))
		n.Add(n, big.NewInt(u.SoftDeletedBytes))
		n.Mul(n, big.NewInt(u.Seconds))
		return json.Number(n.String()), "By.s", nil
	case RegionalArchiveClassA:
		return json.Number(strconv.FormatInt(u.ClassAOperations, 10)), "count", nil
	case RegionalArchiveClassB:
		return json.Number(strconv.FormatInt(u.ClassBOperations, 10)), "count", nil
	case RegionalArchiveRetrieval:
		return json.Number(strconv.FormatInt(u.RetrievalBytes, 10)), "By", nil
	case RegionalArchiveEarlyDelete:
		n := new(big.Int).Mul(big.NewInt(u.EarlyDeletedBytes), big.NewInt(u.EarlyDeleteRemainingSeconds))
		return json.Number(n.String()), "By.s", nil
	default:
		return "", "", ErrUnpricedSelection
	}
}
