// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"strconv"
	"time"
)

const MonitoringCatalogService = "services/58CD-E7C3-72CA"

type MonitoringProduct string

const (
	MonitoringMetricVolume MonitoringProduct = "monitoring-metric-volume"
	MonitoringQueryUnits   MonitoringProduct = "monitoring-query-time-series"
)

// SelectMonitoring prices byte-based ingestion and the current query meter.
// The obsolete Monitoring API Requests SKU is never a fallback, even if its
// catalog record has no rate. Sample-based ingestion uses separate tariffs.
func (c Catalog) SelectMonitoring(p MonitoringProduct, region string, at time.Time) (CatalogQuote, error) {
	description, unit, base := "", "", ""
	switch p {
	case MonitoringMetricVolume:
		description, unit, base = "Metric Volume", "MiBy", "By"
	case MonitoringQueryUnits:
		description, unit, base = "Time series billed count", "count", "count"
	default:
		return CatalogQuote{}, ErrUnpricedSelection
	}
	category := CatalogCategory{ServiceDisplayName: "Cloud Monitoring", ResourceFamily: "ApplicationServices", ResourceGroup: "Monitoring", UsageType: "OnDemand"}
	return c.selectGlobalServiceRate(MonitoringCatalogService, description, category, region, unit, base, at)
}

// MonitoringUsage contains total billable quantities for one explicit interval.
// MetricBytes is the byte-metered ingestion forecast, not network payload size.
// QueryUnits sums max(1,time series returned) for each billable external query;
// it excludes free console queries, writes and reads that cannot return series.
// No shared free allowance is deducted. Sample ingestion, uptime/synthetic
// executions and alert-policy charges are outside this subtotal.
// https://cloud.google.com/products/observability/pricing
// All quantities are assumptions, not observations or enforced usage caps.
type MonitoringUsage struct {
	Seconds     int64 `json:"seconds"`
	MetricBytes int64 `json:"metricBytes"`
	QueryUnits  int64 `json:"queryUnits"`
}

func (u MonitoringUsage) BaseQuantity(p MonitoringProduct) (json.Number, string, error) {
	if u.Seconds <= 0 || u.MetricBytes < 0 || u.QueryUnits < 0 {
		return "", "", ErrInvalidCatalogExpression
	}
	switch p {
	case MonitoringMetricVolume:
		return json.Number(strconv.FormatInt(u.MetricBytes, 10)), "By", nil
	case MonitoringQueryUnits:
		return json.Number(strconv.FormatInt(u.QueryUnits, 10)), "count", nil
	default:
		return "", "", ErrUnpricedSelection
	}
}
