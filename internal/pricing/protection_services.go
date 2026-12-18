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

const LoggingCatalogService = "services/5490-F7B7-8DF6"
const SecretManagerCatalogService = "services/EE82-7A5E-871C"

type ProtectionServiceProduct string

const (
	LoggingIngestion            ProtectionServiceProduct = "logging-ingestion"
	LoggingRetention            ProtectionServiceProduct = "logging-additional-retention"
	SecretVersionReplicas       ProtectionServiceProduct = "secret-version-replicas"
	SecretAccessOperations      ProtectionServiceProduct = "secret-access-operations"
	SecretRotationNotifications ProtectionServiceProduct = "secret-rotation-notifications"
)

// Service selects a public catalog, never a billing account or project.
func (p ProtectionServiceProduct) Service() string {
	switch p {
	case LoggingIngestion, LoggingRetention:
		return LoggingCatalogService
	case SecretVersionReplicas, SecretAccessOperations, SecretRotationNotifications:
		return SecretManagerCatalogService
	default:
		return ""
	}
}

// SelectProtectionService uses verified catalog descriptions/categories and
// unit dimensions, not fixed prices. Ordinary log storage must not match the
// separately priced Vended Logs SKU. Regional/parameter secrets are not inferred.
func (c Catalog) SelectProtectionService(p ProtectionServiceProduct, region string, at time.Time) (CatalogQuote, error) {
	category := CatalogCategory{ResourceFamily: "ApplicationServices", UsageType: "OnDemand"}
	description, unit, base := "", "", ""
	switch p {
	case LoggingIngestion:
		description, unit, base = "Log Storage cost", "GiBy", "By"
	case LoggingRetention:
		description, unit, base = "Log Retention cost", "GiBy.mo", "By.s"
	case SecretVersionReplicas:
		description, unit, base = "Secret version replica storage", "mo", "s"
	case SecretAccessOperations:
		description, unit, base = "Secret access operations", "count", "count"
	case SecretRotationNotifications:
		description, unit, base = "Secret rotate operations", "count", "count"
	default:
		return CatalogQuote{}, ErrUnpricedSelection
	}
	if p.Service() == LoggingCatalogService {
		category.ServiceDisplayName = "Cloud Logging"
		category.ResourceGroup = "Logs"
	} else {
		category.ServiceDisplayName = "Secret Manager"
		category.ResourceGroup = "SecretManager"
	}
	return c.selectGlobalServiceRate(p.Service(), description, category, region, unit, base, at)
}

// selectGlobalServiceRate is used only by closed product mappings. Global
// forecasts must not silently accept a new regional tariff or fuzzy SKU match.
func (c Catalog) selectGlobalServiceRate(service, description string, category CatalogCategory, region, unit, base string, at time.Time) (CatalogQuote, error) {
	selected := ""
	for name, entry := range c.entries {
		s := entry.wire
		if !strings.HasPrefix(name, service+"/skus/") || s.Provider != "Google" || s.Category != category || s.Description != description {
			continue
		}
		// These forecasts aggregate replicas/copies using the verified global
		// tariff. A future regional tariff needs explicit per-location usage.
		if s.Geography.Type != "GLOBAL" || len(s.Geography.Regions) != 0 {
			return CatalogQuote{}, ErrUnpricedSelection
		}
		if !catalogRegionMatches(s, region) {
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
	if q.expression.usageUnit != unit || q.expression.baseUnit != base || (base == "count" && q.expression.conversion.Cmp(big.NewRat(1, 1)) != 0) {
		return CatalogQuote{}, ErrInvalidCatalogExpression
	}
	return q, nil
}

// ProtectionServiceUsage is an explicit interval forecast, not measured usage.
// ActiveVersionReplicas includes enabled AND disabled versions in every billed
// replica location; automatic replication counts as one location. Additional
// retention bytes are a constant billed capacity beyond the included Logging
// retention, not all bytes ingested. Include each chargeable log-bucket copy.
// No shared free allowance or automatic destruction/expiry is assumed.
// https://cloud.google.com/secret-manager/pricing
// https://cloud.google.com/products/observability/pricing
// Monitoring, Pub/Sub delivery and Vended Logs require separate forecasts.
type ProtectionServiceUsage struct {
	Seconds                     int64 `json:"seconds"`
	LogIngestedBytes            int64 `json:"logIngestedBytes"`
	LogAdditionalRetentionBytes int64 `json:"logAdditionalRetentionBytes"`
	ActiveVersionReplicas       int64 `json:"activeVersionReplicas"`
	SecretAccessOperations      int64 `json:"accessOperations"`
	SecretRotationNotifications int64 `json:"rotationNotifications"`
}

func (u ProtectionServiceUsage) BaseQuantity(p ProtectionServiceProduct) (json.Number, string, error) {
	if u.Seconds <= 0 || u.LogIngestedBytes < 0 || u.LogAdditionalRetentionBytes < 0 || u.ActiveVersionReplicas < 0 || u.SecretAccessOperations < 0 || u.SecretRotationNotifications < 0 {
		return "", "", ErrInvalidCatalogExpression
	}
	product := func(n int64) json.Number {
		return json.Number(new(big.Int).Mul(big.NewInt(n), big.NewInt(u.Seconds)).String())
	}
	switch p {
	case LoggingIngestion:
		return json.Number(strconv.FormatInt(u.LogIngestedBytes, 10)), "By", nil
	case LoggingRetention:
		return product(u.LogAdditionalRetentionBytes), "By.s", nil
	case SecretVersionReplicas:
		return product(u.ActiveVersionReplicas), "s", nil
	case SecretAccessOperations:
		return json.Number(strconv.FormatInt(u.SecretAccessOperations, 10)), "count", nil
	case SecretRotationNotifications:
		return json.Number(strconv.FormatInt(u.SecretRotationNotifications, 10)), "count", nil
	default:
		return "", "", ErrUnpricedSelection
	}
}
