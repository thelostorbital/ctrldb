// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// All eleven groups are required, including explicit zero-usage quotes. These
// are original in-process pricing results, never imported CLI/display JSON.
type deploymentCostParts struct {
	infrastructure PlannedInfrastructureCost
	storage        StorageForecastCost
	copy           PlannedStorageCopyCost
	internet       PlannedInternetCost
	restore        PlannedRestoreCost
	services       PlannedProtectionServiceCost
	monitoring     PlannedMonitoringCost
	archive        PlannedAuditArchiveCost
	networkLogs    PlannedNetworkLogCost
	transfer       PlannedComputeTransferCost
	nat            PlannedPublicNATCost
}

// Consistent component evidence is a prerequisite for admission, not complete
// spending admission itself. Runtime/workload coverage, retention tails, the
// approved ceiling and disposable-session cleanup/reservations remain separate.
// There is deliberately no constructor from a saved or redacted document.
type deploymentCostEvidence struct {
	planHash, projectNumber string
	seconds, micros         int64
	observedAt, validUntil  time.Time
	document                []byte
}

func (v deploymentCostEvidence) JSON() []byte { return bytes.Clone(v.document) }
func (v deploymentCostEvidence) freshFor(p provision.Plan, projectNumber string, seconds int64, at time.Time) bool {
	r, err := p.Review(at)
	return err == nil && r.Validity == "current" && r.DocumentSHA256 == v.planHash && projectNumber == v.projectNumber && seconds == v.seconds && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

func bindDeploymentCostEvidence(p provision.Plan, projectNumber string, seconds int64, parts deploymentCostParts, at time.Time) (deploymentCostEvidence, error) {
	fail := func() (deploymentCostEvidence, error) {
		return deploymentCostEvidence{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || !iamUniqueIDPattern.MatchString(projectNumber) || !iamValidUTC(at) || seconds < 60 {
		return fail()
	}
	storage, err := provision.ParseStorageForecast(parts.storage.forecast, p, at)
	if err != nil {
		return fail()
	}
	growth, err := provision.ParseBackupGrowthForecast(parts.storage.growth, p, at)
	if err != nil || !parts.storage.FreshForBackupGrowth(p, storage, growth, seconds, parts.copy.transferredBytes, at) {
		return fail()
	}
	transfer, err := provision.ParseComputeTransferForecast(parts.transfer.forecast, p, at)
	if err != nil {
		return fail()
	}
	if !parts.infrastructure.FreshFor(p, at) || !parts.copy.FreshFor(p, seconds, parts.copy.transferredBytes, at) || !parts.internet.FreshFor(p, seconds, parts.internet.outboundBytes, at) || !parts.restore.FreshFor(p, parts.restore.usage, seconds, at) || !parts.services.CoversInitialEscrow(p, parts.services.usage, at) || !parts.monitoring.FreshFor(p, parts.monitoring.usage, at) || !parts.archive.FreshFor(p, parts.archive.usage, at) || !parts.networkLogs.FreshFor(p, parts.networkLogs.usage, at) || !parts.transfer.FreshFor(p, transfer, seconds, at) || !parts.nat.FreshFor(p, parts.nat.usage, at) {
		return fail()
	}
	if parts.services.usage.Seconds != seconds || parts.monitoring.usage.Seconds != seconds || parts.archive.usage.Seconds != seconds || parts.networkLogs.usage.Seconds != seconds || parts.nat.usage.Seconds != seconds {
		return fail()
	}
	for _, cost := range parts.infrastructure.costs {
		if cost.usage.Seconds != seconds {
			return fail()
		}
	}
	// Bind restore rates to the SAME primary estimate, not another individually
	// valid quote for this plan. This preserves its observed capacity and interval.
	if !bytes.Equal(parts.restore.base.JSON(), parts.infrastructure.JSON()) {
		return fail()
	}
	// Conservatively cover all forecast NAT outbound bytes with the maximum
	// Premium destination rate. No unverified free-route allowance is deducted.
	if parts.internet.outboundBytes < parts.nat.usage.OutboundBytes {
		return fail()
	}
	if !parts.restore.usage.NATVMTimeCoveredBy(parts.nat.usage) {
		return fail()
	}
	quotes := []PricingQuote{parts.copy.quote}
	for _, cost := range parts.infrastructure.costs {
		quotes = append(quotes, cost.quote)
	}
	for _, cost := range parts.restore.costs {
		quotes = append(quotes, cost.quote)
	}
	for _, cost := range parts.storage.costs {
		quotes = append(quotes, cost.cost.quotes...)
	}
	for _, group := range [][]PricingQuote{parts.internet.quotes, parts.services.quotes, parts.monitoring.quotes, parts.archive.quotes, parts.networkLogs.quotes, parts.transfer.quotes, parts.nat.cost.quotes} {
		quotes = append(quotes, group...)
	}
	for _, q := range quotes {
		if !q.FreshAt(at) || q.catalog.projectNumber != projectNumber || q.catalog.request.Account != r.Account || q.catalog.request.Project != r.Project {
			return fail()
		}
	}
	type component struct {
		Name       string
		Micros     int64
		ValidUntil time.Time
		Receipt    json.RawMessage
	}
	components := []component{
		{"computeAndDisks", parts.infrastructure.subtotal, parts.infrastructure.validUntil, parts.infrastructure.JSON()},
		{"storage", parts.storage.subtotal, parts.storage.validUntil, parts.storage.JSON()},
		{"backupCopy", parts.copy.micros, parts.copy.validUntil, parts.copy.JSON()},
		{"premiumInternet", parts.internet.micros, parts.internet.validUntil, parts.internet.JSON()},
		{"restoreCapacity", parts.restore.micros, parts.restore.validUntil, parts.restore.JSON()},
		{"protectionServices", parts.services.micros, parts.services.validUntil, parts.services.JSON()},
		{"monitoring", parts.monitoring.micros, parts.monitoring.validUntil, parts.monitoring.JSON()},
		{"auditArchive", parts.archive.micros, parts.archive.validUntil, parts.archive.JSON()},
		{"networkLogs", parts.networkLogs.micros, parts.networkLogs.validUntil, parts.networkLogs.JSON()},
		{"computeTransfer", parts.transfer.micros, parts.transfer.validUntil, parts.transfer.JSON()},
		{"publicNAT", parts.nat.cost.micros, parts.nat.validUntil, parts.nat.JSON()},
	}
	v := deploymentCostEvidence{planHash: r.DocumentSHA256, projectNumber: projectNumber, seconds: seconds, observedAt: at, validUntil: r.ExpiresAt}
	for _, c := range components {
		if c.Micros < 0 || v.micros > math.MaxInt64-c.Micros || !at.Before(c.ValidUntil) || len(c.Receipt) == 0 || !json.Valid(c.Receipt) {
			return fail()
		}
		v.micros += c.Micros
		if c.ValidUntil.Before(v.validUntil) {
			v.validUntil = c.ValidUntil
		}
	}
	// Keep the original per-quote deadlines too: parent wrappers may never widen
	// their constituent observations when this evidence is consumed later.
	for _, q := range quotes {
		if q.catalog.validUntil.Before(v.validUntil) {
			v.validUntil = q.catalog.validUntil
		}
	}
	v.document, err = json.Marshal(struct {
		Schema, PlanSHA256, ProjectNumber, Currency string
		Seconds, SubtotalMicros                     int64
		CompleteDeploymentEstimate                  bool
		ObservedAt, ValidUntil                      time.Time
		Components                                  []component
	}{"DeploymentCostEvidenceV1", v.planHash, projectNumber, "USD", seconds, v.micros, false, at, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}

// NATVMTimeCoveredBy checks one forecast's assigned-VM seconds against the
// primary interval plus every restore's full VM lifetime, including tails
// beyond that interval. It is a necessary cost-coverage check, not evidence of
// actual NAT allocation, concurrency limits, address lifetime or safe cleanup.
func (u RestoreComputeUsage) NATVMTimeCoveredBy(nat pricing.PublicNATUsage) bool {
	if !u.Valid() || nat.Seconds < 60 || nat.AssignedVMs < 1 || (u.Runs > 0 && nat.AssignedVMs < 2) {
		return false
	}
	if _, _, err := nat.BaseQuantity(pricing.PublicNATGateway); err != nil {
		return false
	}
	needed := new(big.Int).Mul(big.NewInt(u.Runs), big.NewInt(u.ComputeSecondsPerRun))
	needed.Add(needed, big.NewInt(nat.Seconds))
	supplied := new(big.Int).Mul(big.NewInt(nat.AssignedVMs), big.NewInt(nat.Seconds))
	return supplied.Cmp(needed) >= 0
}
