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

// DeploymentCostComponents requires all eleven groups, including explicit zero-usage quotes. These
// are original in-process pricing results, never imported CLI/display JSON.
type DeploymentCostComponents struct {
	Infrastructure PlannedInfrastructureCost
	Storage        StorageForecastCost
	Copy           PlannedStorageCopyCost
	Internet       PlannedInternetCost
	Restore        PlannedRestoreCost
	Services       PlannedProtectionServiceCost
	Monitoring     PlannedMonitoringCost
	Archive        PlannedAuditArchiveCost
	NetworkLogs    PlannedNetworkLogCost
	Transfer       PlannedComputeTransferCost
	NAT            PlannedPublicNATCost
}

// Check binds original component observations to the same provider project,
// plan and interval before the CLI displays their combined forecast. This is
// component consistency, not spending approval or complete workload coverage.
func (parts DeploymentCostComponents) Check(p provision.Plan, seconds int64, at time.Time) error {
	_, err := parts.Review(p, seconds, at)
	return err
}

// Review returns the exact checked forecast for local operator review. Saved
// bytes do not reconstruct provider observations or confer execution authority.
func (parts DeploymentCostComponents) Review(p provision.Plan, seconds int64, at time.Time) ([]byte, error) {
	if len(parts.Infrastructure.costs) != 4 {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	projectNumber := parts.Infrastructure.costs[0].quote.catalog.projectNumber
	value, err := bindDeploymentCostEvidence(p, projectNumber, seconds, parts, at)
	if err != nil {
		return nil, err
	}
	return value.JSON(), nil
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

func bindDeploymentCostEvidence(p provision.Plan, projectNumber string, seconds int64, parts DeploymentCostComponents, at time.Time) (deploymentCostEvidence, error) {
	fail := func() (deploymentCostEvidence, error) {
		return deploymentCostEvidence{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || !iamUniqueIDPattern.MatchString(projectNumber) || !iamValidUTC(at) || seconds < 60 {
		return fail()
	}
	storage, err := provision.ParseStorageForecast(parts.Storage.forecast, p, at)
	if err != nil {
		return fail()
	}
	growth, err := provision.ParseBackupGrowthForecast(parts.Storage.growth, p, at)
	if err != nil || !parts.Storage.FreshForBackupGrowth(p, storage, growth, seconds, parts.Copy.transferredBytes, at) {
		return fail()
	}
	transfer, err := provision.ParseComputeTransferForecast(parts.Transfer.forecast, p, at)
	if err != nil {
		return fail()
	}
	if !parts.Infrastructure.FreshFor(p, at) || !parts.Copy.FreshFor(p, seconds, parts.Copy.transferredBytes, at) || !parts.Internet.FreshFor(p, seconds, parts.Internet.outboundBytes, at) || !parts.Restore.FreshFor(p, parts.Restore.usage, seconds, at) || !parts.Services.CoversInitialEscrow(p, parts.Services.usage, at) || !parts.Monitoring.FreshFor(p, parts.Monitoring.usage, at) || !parts.Archive.FreshFor(p, parts.Archive.usage, at) || !parts.NetworkLogs.FreshFor(p, parts.NetworkLogs.usage, at) || !parts.Transfer.FreshFor(p, transfer, seconds, at) || !parts.NAT.FreshFor(p, parts.NAT.usage, at) {
		return fail()
	}
	if parts.Services.usage.Seconds != seconds || parts.Monitoring.usage.Seconds != seconds || parts.Archive.usage.Seconds != seconds || parts.NetworkLogs.usage.Seconds != seconds || parts.NAT.usage.Seconds != seconds {
		return fail()
	}
	for _, cost := range parts.Infrastructure.costs {
		if cost.usage.Seconds != seconds {
			return fail()
		}
	}
	// Bind restore rates to the SAME primary estimate, not another individually
	// valid quote for this plan. This preserves its observed capacity and interval.
	if !bytes.Equal(parts.Restore.base.JSON(), parts.Infrastructure.JSON()) {
		return fail()
	}
	// Conservatively cover all forecast NAT outbound bytes with the maximum
	// Premium destination rate. No unverified free-route allowance is deducted.
	if parts.Internet.outboundBytes < parts.NAT.usage.OutboundBytes {
		return fail()
	}
	if !parts.Restore.usage.NATVMTimeCoveredBy(parts.NAT.usage) {
		return fail()
	}
	quotes := parts.quotes()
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
		{"computeAndDisks", parts.Infrastructure.subtotal, parts.Infrastructure.validUntil, parts.Infrastructure.JSON()},
		{"storage", parts.Storage.subtotal, parts.Storage.validUntil, parts.Storage.JSON()},
		{"backupCopy", parts.Copy.micros, parts.Copy.validUntil, parts.Copy.JSON()},
		{"premiumInternet", parts.Internet.micros, parts.Internet.validUntil, parts.Internet.JSON()},
		{"restoreCapacity", parts.Restore.micros, parts.Restore.validUntil, parts.Restore.JSON()},
		{"protectionServices", parts.Services.micros, parts.Services.validUntil, parts.Services.JSON()},
		{"monitoring", parts.Monitoring.micros, parts.Monitoring.validUntil, parts.Monitoring.JSON()},
		{"auditArchive", parts.Archive.micros, parts.Archive.validUntil, parts.Archive.JSON()},
		{"networkLogs", parts.NetworkLogs.micros, parts.NetworkLogs.validUntil, parts.NetworkLogs.JSON()},
		{"computeTransfer", parts.Transfer.micros, parts.Transfer.validUntil, parts.Transfer.JSON()},
		{"publicNAT", parts.NAT.cost.micros, parts.NAT.validUntil, parts.NAT.JSON()},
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

func (parts DeploymentCostComponents) quotes() []PricingQuote {
	quotes := []PricingQuote{parts.Copy.quote}
	for _, cost := range parts.Infrastructure.costs {
		quotes = append(quotes, cost.quote)
	}
	for _, cost := range parts.Restore.costs {
		quotes = append(quotes, cost.quote)
	}
	for _, cost := range parts.Storage.costs {
		quotes = append(quotes, cost.cost.quotes...)
	}
	for _, group := range [][]PricingQuote{parts.Internet.quotes, parts.Services.quotes, parts.Monitoring.quotes, parts.Archive.quotes, parts.NetworkLogs.quotes, parts.Transfer.quotes, parts.NAT.cost.quotes} {
		quotes = append(quotes, group...)
	}
	return quotes
}
