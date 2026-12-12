// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (run *invocation) provisioningCost(args []string) int {
	return run.provisioningCostWith(args, nil)
}

// approvedCostAction receives the plan, approval and freshly observed cost
// components only after they matched the exact approved quantities and
// subtotal. The pricing context remains valid for the callback's admission.
type approvedCostAction func(ctx context.Context, client *gcp.ReadClient, plan provision.Plan, approval control.DeploymentApproval, components gcp.DeploymentCostComponents, seconds int64) int

// costReadTimeout bounds one complete pricing read.
const costReadTimeout = 15 * time.Minute

func (run *invocation) provisioningCostWith(args []string, action approvedCostAction) int {
	set := newFlagSet("provision cost", run.stderr)
	path := set.String("plan", "", "saved deployment review artifact")
	account := set.String("account", "", "explicit account matching the reviewed plan")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	approvalPath := set.String("approval", "", "compare fresh forecast with exact approved quantities and subtotal")
	reviewOutput := set.String("review-out", "", "create-only private all-component monthly forecast for explicit consent")
	month := set.String("cost-month", "", "UTC calendar month YYYY-MM for proposed-ceiling comparison; seconds must match exactly")
	seconds := set.Int64("seconds", 0, "explicit continuous charged duration, at least 60 seconds")
	restoreRuns := set.Int64("restore-runs", -1, "number of same-profile isolated restore runs; requires all three restore inputs")
	restoreCompute := set.Int64("restore-compute-seconds-per-run", -1, "charged VM lifetime per restore run, at least 60 seconds")
	restoreDisk := set.Int64("restore-disk-seconds-per-run", -1, "charged disk lifetime per restore run, including cleanup delay")
	networkGenerated := set.Int64("network-log-generated-bytes", -1, "network log bytes generated before exclusions; requires all three network-log inputs")
	networkStored := set.Int64("network-log-stored-bytes", -1, "network log bytes stored across all charged Logging copies")
	networkRetained := set.Int64("network-log-additional-retention-bytes", -1, "constant network log bytes charged beyond included retention")
	internetBytes := set.Int64("internet-outbound-bytes", -1, "total Premium Tier outbound bytes; priced at the highest destination tariff")
	copyBytes := set.Int64("dr-copy-bytes", -1, "forecast total bytes copied from home backup to DR; requires --storage-forecast")
	transferPath := set.String("compute-transfer-forecast", "", "explicit directed private VM traffic bound to this plan and duration")
	archivePath := set.String("audit-archive-forecast", "", "explicit audit Archive usage file bound to this plan and duration")
	growthPath := set.String("backup-growth-forecast", "", "retained backup/PITR growth assumptions; requires storage forecast and DR copy bytes")
	storagePath := set.String("storage-forecast", "", "explicit four-bucket forecast file bound to this plan and duration")
	natVMs := set.Int64("nat-assigned-vms", -1, "forecast concurrent VMs using NAT; requires all four NAT inputs")
	natIPs := set.Int64("nat-external-ips", -1, "forecast allocated NAT IP count")
	natInbound := set.Int64("nat-inbound-bytes", -1, "forecast inbound NAT-processed bytes")
	natOutbound := set.Int64("nat-outbound-bytes", -1, "forecast outbound NAT-processed bytes")
	logBytes := set.Int64("log-ingested-bytes", -1, "forecast ordinary billable log bytes, including copies; requires all logging/secret inputs")
	logRetained := set.Int64("log-additional-retention-bytes", -1, "forecast constant log capacity billed beyond included retention")
	secretReplicas := set.Int64("secret-active-version-replicas", -1, "forecast enabled and disabled secret versions across billed locations")
	secretAccess := set.Int64("secret-access-operations", -1, "forecast total access-secret-version operations")
	secretRotations := set.Int64("secret-rotation-notifications", -1, "forecast Secret Manager rotation notifications, excluding Pub/Sub delivery charges")
	metricBytes := set.Int64("monitoring-metric-bytes", -1, "forecast total billable byte-metered metric ingestion; requires both monitoring inputs")
	queryUnits := set.Int64("monitoring-query-units", -1, "sum max(1, time series returned) for each billable external query")
	asJSON := set.Bool("json", false, "emit incomplete component cost receipt")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" || *executable == "" || *seconds < 60 {
		return ExitUsage
	}
	monthRequested := false
	growthRequested := false
	restoreRequested := false
	transferRequested := false
	networkLogsRequested := false
	internetRequested := false
	natRequested := false
	storageRequested := false
	copyRequested := false
	servicesRequested := false
	monitoringRequested := false
	archiveRequested := false
	set.Visit(func(f *flag.Flag) {
		if f.Name == "cost-month" {
			monthRequested = true
		}
		if f.Name == "backup-growth-forecast" {
			growthRequested = true
		}
		if strings.HasPrefix(f.Name, "restore-") {
			restoreRequested = true
		}
		if f.Name == "compute-transfer-forecast" {
			transferRequested = true
		}
		if strings.HasPrefix(f.Name, "network-log-") {
			networkLogsRequested = true
		}
		if f.Name == "internet-outbound-bytes" {
			internetRequested = true
		}
		if f.Name == "audit-archive-forecast" {
			archiveRequested = true
		}
		if strings.HasPrefix(f.Name, "monitoring-") {
			monitoringRequested = true
		}
		if strings.HasPrefix(f.Name, "log-") || strings.HasPrefix(f.Name, "secret-") {
			servicesRequested = true
		}
		if f.Name == "dr-copy-bytes" {
			copyRequested = true
		}
		if f.Name == "storage-forecast" {
			storageRequested = true
		}
		if strings.HasPrefix(f.Name, "nat-") {
			natRequested = true
		}
	})
	allComponentsRequested := storageRequested && copyRequested && restoreRequested && transferRequested && internetRequested && networkLogsRequested && servicesRequested && monitoringRequested && archiveRequested && natRequested
	if (*reviewOutput != "" || *approvalPath != "") && (!allComponentsRequested || !monthRequested) {
		run.errorf("--review-out and --approval require --cost-month and all eleven pricing groups with backup growth")
		return ExitUsage
	}
	if allComponentsRequested && (!growthRequested || *internetBytes < *natOutbound) {
		run.errorf("all-component pricing requires a backup growth forecast and internet bytes covering all NAT outbound bytes")
		return ExitUsage
	}
	if (growthRequested && (*growthPath == "" || !storageRequested || !copyRequested)) || (transferRequested && *transferPath == "") || (internetRequested && *internetBytes < 0) || (archiveRequested && *archivePath == "") || (storageRequested && *storagePath == "") || (copyRequested && (!storageRequested || *copyBytes < 0)) {
		return ExitUsage
	}
	if monthRequested {
		duration, err := costMonthSeconds(*month)
		if err != nil || duration != *seconds {
			return ExitUsage
		}
	}
	restoreUsage := gcp.RestoreComputeUsage{Runs: *restoreRuns, ComputeSecondsPerRun: *restoreCompute, DiskSecondsPerRun: *restoreDisk}
	if restoreRequested && !restoreUsage.Valid() {
		return ExitUsage
	}
	networkLogUsage := pricing.NetworkLogUsage{Seconds: *seconds, GeneratedBytes: *networkGenerated, StoredBytes: *networkStored, AdditionalRetentionBytes: *networkRetained}
	if networkLogsRequested {
		if _, _, err := networkLogUsage.BaseQuantity(pricing.NetworkLogGeneration); err != nil {
			return ExitUsage
		}
	}
	serviceUsage := pricing.ProtectionServiceUsage{Seconds: *seconds, LogIngestedBytes: *logBytes, LogAdditionalRetentionBytes: *logRetained, ActiveVersionReplicas: *secretReplicas, SecretAccessOperations: *secretAccess, SecretRotationNotifications: *secretRotations}
	if servicesRequested {
		if _, _, err := serviceUsage.BaseQuantity(pricing.LoggingIngestion); err != nil {
			return ExitUsage
		}
	}
	monitoringUsage := pricing.MonitoringUsage{Seconds: *seconds, MetricBytes: *metricBytes, QueryUnits: *queryUnits}
	if monitoringRequested {
		if _, _, err := monitoringUsage.BaseQuantity(pricing.MonitoringMetricVolume); err != nil {
			return ExitUsage
		}
	}
	natUsage := pricing.PublicNATUsage{Seconds: *seconds, AssignedVMs: *natVMs, ExternalIPs: *natIPs, InboundBytes: *natInbound, OutboundBytes: *natOutbound}
	if natRequested {
		if _, _, err := natUsage.BaseQuantity(pricing.PublicNATGateway); err != nil || *natVMs < 1 || (internetRequested && *internetBytes > *natOutbound) {
			return ExitUsage
		}
		if restoreRequested && !restoreUsage.NATVMTimeCoveredBy(natUsage) {
			run.errorf("NAT assigned-VM time must cover the primary interval and every restore's full VM lifetime")
			return ExitUsage
		}
	}
	raw, err := readLocalArtifact(*path, provision.MaxPlanBytes)
	if err != nil {
		run.errorf("read deployment plan: %v", err)
		return ExitPreconditionFailed
	}
	plan, err := provision.Parse(raw)
	if err != nil {
		run.errorf("deployment plan rejected: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.costTime(time.Time{})
	if err != nil {
		run.errorf("cost review clock unavailable")
		return ExitPreconditionFailed
	}
	review, err := plan.Review(now)
	if err != nil || review.Validity != "current" || review.Account != *account {
		run.errorf("cost requires a current plan for the explicit account")
		return ExitPreconditionFailed
	}
	var approval control.DeploymentApproval
	if *approvalPath != "" {
		raw, readErr := readLocalArtifact(*approvalPath, control.MaxEnvelopeBytes)
		if readErr == nil {
			approval, readErr = control.ParseDeploymentApproval(raw)
		}
		if readErr != nil || !approval.ValidAt(now) || approval.CostReviewSHA256() == "" || !bytes.Equal(approval.PlanJSON(), plan.JSON()) {
			run.errorf("cost comparison requires current cost-bound approval for this exact plan")
			return ExitPreconditionFailed
		}
	}
	var forecast provision.StorageForecast
	if storageRequested {
		forecastRaw, err := readLocalArtifact(*storagePath, provision.MaxStorageForecastBytes)
		if err != nil {
			run.errorf("read storage forecast: %v", err)
			return ExitPreconditionFailed
		}
		forecast, err = provision.ParseStorageForecast(forecastRaw, plan, now)
		if err != nil || !forecast.ForPlan(plan, *seconds, now) {
			run.errorf("storage forecast must contain all four buckets for this plan and duration")
			return ExitPreconditionFailed
		}
	}
	var archiveForecast provision.AuditArchiveForecast
	if archiveRequested {
		raw, err := readLocalArtifact(*archivePath, provision.MaxArchiveForecastBytes)
		if err != nil {
			run.errorf("read audit Archive forecast: %v", err)
			return ExitPreconditionFailed
		}
		archiveForecast, err = provision.ParseAuditArchiveForecast(raw, plan, now)
		if err != nil || !archiveForecast.ForPlan(plan, *seconds, now) {
			run.errorf("audit Archive forecast must match this plan and duration")
			return ExitPreconditionFailed
		}
	}
	var transferForecast provision.ComputeTransferForecast
	if transferRequested {
		raw, err := readLocalArtifact(*transferPath, provision.MaxComputeTransferForecastBytes)
		if err != nil {
			run.errorf("read Compute transfer forecast: %v", err)
			return ExitPreconditionFailed
		}
		transferForecast, err = provision.ParseComputeTransferForecast(raw, plan, now)
		if err != nil || !transferForecast.ForPlan(plan, *seconds, now) {
			run.errorf("Compute transfer forecast must match this plan and duration")
			return ExitPreconditionFailed
		}
	}
	var growthForecast provision.BackupGrowthForecast
	if growthRequested {
		raw, err := readLocalArtifact(*growthPath, provision.MaxBackupGrowthForecastBytes)
		if err != nil {
			run.errorf("read backup growth forecast: %v", err)
			return ExitPreconditionFailed
		}
		growthForecast, err = provision.ParseBackupGrowthForecast(raw, plan, now)
		if err != nil || !growthForecast.CoveredBy(plan, forecast, *seconds, *copyBytes, now) {
			run.errorf("backup growth forecast requires matching plan, interval, retained capacity, write operations and DR copy bytes")
			return ExitPreconditionFailed
		}
	}
	client, err := run.readClient(*executable)
	if err != nil {
		run.errorf("cost reader unavailable: %v", err)
		return ExitPreconditionFailed
	}
	// Quotes live MaxPricingEvidenceLifetime; the whole read is bounded more
	// tightly so a stalled provider cannot hold the command open.
	ctx, cancel := context.WithTimeout(run.environment.Context, costReadTimeout)
	defer cancel()
	ctx, err = client.ReusePricingCatalogs(ctx)
	if err != nil {
		run.errorf("pricing session unavailable: %v", err)
		return ExitPreconditionFailed
	}
	if *approvalPath != "" {
		// The approved forecast names every catalog scope; read them in one
		// identity-bracketed batch so the full re-pricing fits its window.
		requests, err := gcp.ApprovedPricingCatalogRequests(approval.CostReviewJSON())
		if err == nil {
			err = client.PrefetchPricingCatalogs(ctx, requests)
		}
		if err != nil {
			run.errorf("approved pricing catalogs unavailable: %v", err)
			return ExitPreconditionFailed
		}
	}
	cost, err := client.ObservePlannedInfrastructureCost(ctx, plan, *seconds)
	if err != nil {
		run.errorf("infrastructure cost observation failed: %v", err)
		return ExitPreconditionFailed
	}
	finished, err := run.costTime(now)
	if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, finished) {
		run.errorf("infrastructure pricing expired before output")
		return ExitStalePlan
	}
	var restore gcp.PlannedRestoreCost
	restoreFresh := func(at time.Time) bool {
		return !restoreRequested || restore.FreshFor(plan, restoreUsage, *seconds, at)
	}
	if restoreRequested {
		restore, err = client.ObservePlannedRestoreCost(ctx, plan, cost, restoreUsage, *seconds)
		if err != nil {
			run.errorf("restore capacity cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var transfer gcp.PlannedComputeTransferCost
	transferFresh := func(at time.Time) bool {
		return !transferRequested || transfer.FreshFor(plan, transferForecast, *seconds, at)
	}
	if transferRequested {
		transfer, err = client.ObservePlannedComputeTransferCost(ctx, plan, transferForecast, *seconds)
		if err != nil {
			run.errorf("Compute transfer cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var internet gcp.PlannedInternetCost
	internetFresh := func(at time.Time) bool {
		return !internetRequested || internet.FreshFor(plan, *seconds, *internetBytes, at)
	}
	if internetRequested {
		internet, err = client.ObservePlannedInternetCost(ctx, plan, *seconds, *internetBytes)
		if err != nil {
			run.errorf("internet transfer cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var networkLogs gcp.PlannedNetworkLogCost
	networkLogsFresh := func(at time.Time) bool {
		return !networkLogsRequested || networkLogs.FreshFor(plan, networkLogUsage, at)
	}
	if networkLogsRequested {
		networkLogs, err = client.ObservePlannedNetworkLogCost(ctx, plan, networkLogUsage)
		if err != nil {
			run.errorf("network log cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var services gcp.PlannedProtectionServiceCost
	servicesFresh := func(at time.Time) bool { return !servicesRequested || services.FreshFor(plan, serviceUsage, at) }
	if servicesRequested {
		services, err = client.ObservePlannedProtectionServiceCost(ctx, plan, serviceUsage)
		if err != nil {
			run.errorf("logging and Secret Manager cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) || !servicesFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var monitoring gcp.PlannedMonitoringCost
	monitoringFresh := func(at time.Time) bool { return !monitoringRequested || monitoring.FreshFor(plan, monitoringUsage, at) }
	if monitoringRequested {
		monitoring, err = client.ObservePlannedMonitoringCost(ctx, plan, monitoringUsage)
		if err != nil {
			run.errorf("monitoring cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) || !servicesFresh(checked) || !monitoringFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var archive gcp.PlannedAuditArchiveCost
	archiveFresh := func(at time.Time) bool {
		return !archiveRequested || archive.FreshFor(plan, archiveForecast.Usage(), at)
	}
	if archiveRequested {
		archive, err = client.ObservePlannedAuditArchiveCost(ctx, plan, archiveForecast.Usage())
		if err != nil {
			run.errorf("audit Archive cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) || !servicesFresh(checked) || !monitoringFresh(checked) || !archiveFresh(checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	var nat gcp.PlannedPublicNATCost
	if natRequested {
		nat, err = client.ObservePlannedPublicNATCost(ctx, plan, natUsage)
		if err != nil {
			run.errorf("NAT cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) || !servicesFresh(checked) || !monitoringFresh(checked) || !archiveFresh(checked) || !nat.FreshFor(plan, natUsage, checked) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
	}
	monthly := func(storage, copyCost []byte) int {
		if ctx.Err() != nil {
			return ExitStalePlan
		}
		raw, err := monthlyCostComponents(*seconds, map[string][]byte{
			"computeAndDisks": cost.JSON(), "publicNAT": nat.JSON(), "storage": storage,
			"backupCopy": copyCost, "protectionServices": services.JSON(), "monitoring": monitoring.JSON(),
			"auditArchive": archive.JSON(), "premiumInternet": internet.JSON(), "networkLogs": networkLogs.JSON(),
			"computeTransfer": transfer.JSON(), "restoreCapacity": restore.JSON(),
		})
		if err != nil {
			return ExitError
		}
		return run.writeMonthlyCostComparison(plan, *month, *seconds, raw, *asJSON, finished)
	}
	if storageRequested {
		storage, err := client.ObserveStorageForecastCost(ctx, plan, forecast, *seconds)
		if err != nil {
			run.errorf("storage cost observation failed: %v", err)
			return ExitPreconditionFailed
		}
		checked, err := run.costTime(finished)
		if err != nil || ctx.Err() != nil {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		if growthRequested {
			storage, err = storage.WithBackupGrowth(plan, forecast, growthForecast, *seconds, *copyBytes, checked)
			if err != nil {
				run.errorf("backup growth forecast no longer matches storage pricing")
				return ExitPreconditionFailed
			}
		}
		storageFresh := func(at time.Time) bool {
			return storage.FreshFor(plan, forecast, *seconds, at) && (!growthRequested || storage.FreshForBackupGrowth(plan, forecast, growthForecast, *seconds, *copyBytes, at))
		}
		if ctx.Err() != nil || !cost.FreshFor(plan, checked) || !restoreFresh(checked) || !transferFresh(checked) || !internetFresh(checked) || !networkLogsFresh(checked) || !servicesFresh(checked) || !monitoringFresh(checked) || !archiveFresh(checked) || !storageFresh(checked) || (natRequested && !nat.FreshFor(plan, natUsage, checked)) {
			run.errorf("component pricing expired before output")
			return ExitStalePlan
		}
		finished = checked
		var copyReceipt []byte
		if copyRequested {
			copyCost, err := client.ObservePlannedStorageCopyCost(ctx, plan, *seconds, *copyBytes)
			if err != nil {
				run.errorf("DR copy cost observation failed: %v", err)
				return ExitPreconditionFailed
			}
			final, err := run.costTime(checked)
			if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, final) || !restoreFresh(final) || !transferFresh(final) || !internetFresh(final) || !networkLogsFresh(final) || !servicesFresh(final) || !monitoringFresh(final) || !archiveFresh(final) || !storageFresh(final) || !copyCost.FreshFor(plan, *seconds, *copyBytes, final) || (natRequested && !nat.FreshFor(plan, natUsage, final)) {
				run.errorf("component pricing expired before output")
				return ExitStalePlan
			}
			finished = final
			if allComponentsRequested {
				components := gcp.DeploymentCostComponents{
					Infrastructure: cost, Storage: storage, Copy: copyCost,
					Internet: internet, Restore: restore, Services: services,
					Monitoring: monitoring, Archive: archive, NetworkLogs: networkLogs,
					Transfer: transfer, NAT: nat,
				}
				costReview, err := components.Review(plan, *seconds, final)
				if err != nil {
					run.errorf("deployment component estimates do not share current project, plan, duration or required coverage")
					return ExitPreconditionFailed
				}
				if *approvalPath != "" {
					_, err = components.ReviewApproval(approval, *seconds, final)
					if err != nil {
						run.errorf("fresh forecast differs from approved quantities, project or ceiling; review and approve a new forecast")
						return ExitPreconditionFailed
					}
				}
				if *reviewOutput != "" {
					checked, clockErr := run.costTime(final)
					if clockErr != nil || ctx.Err() != nil || components.Check(plan, *seconds, checked) != nil {
						run.errorf("cost observations expired before review write")
						return ExitStalePlan
					}
					if err := writeExclusive(*reviewOutput, costReview); err != nil {
						run.errorf("write cost review: %v", err)
						return ExitError
					}
				}
				if *approvalPath != "" {
					checked, clockErr := run.costTime(final)
					if clockErr != nil || ctx.Err() != nil {
						return ExitStalePlan
					}
					approvalReview, err := components.ReviewApproval(approval, *seconds, checked)
					if err != nil {
						run.errorf("cost approval or provider observations expired before output")
						return ExitStalePlan
					}
					if action != nil {
						return action(ctx, client, plan, approval, components, *seconds)
					}
					if *asJSON {
						return run.writeJSON(json.RawMessage(approvalReview))
					}
					run.outputf("Fresh prices match approved quantities and do not exceed the approved subtotal. Execution admission remains separate.")
				}
			}
			copyReceipt = copyCost.JSON()
		}
		if monthRequested {
			return monthly(storage.JSON(), copyReceipt)
		}
		return run.writeProvisioningStorageCost(cost.JSON(), nat.JSON(), storage.JSON(), copyReceipt, *seconds, *asJSON, services.JSON(), monitoring.JSON(), archive.JSON(), internet.JSON(), networkLogs.JSON(), transfer.JSON(), restore.JSON())
	}
	if monthRequested {
		return monthly(nil, nil)
	}
	if restoreRequested || transferRequested || servicesRequested || monitoringRequested || archiveRequested || internetRequested || networkLogsRequested {
		return run.writeProvisioningStorageCost(cost.JSON(), nat.JSON(), nil, nil, *seconds, *asJSON, services.JSON(), monitoring.JSON(), archive.JSON(), internet.JSON(), networkLogs.JSON(), transfer.JSON(), restore.JSON())
	}
	if natRequested {
		return run.writeProvisioningCombinedCost(cost.JSON(), nat.JSON(), *seconds, *asJSON)
	}
	if *asJSON {
		return run.writeJSON(json.RawMessage(cost.JSON()))
	}
	var receipt struct {
		Subtotal int64     `json:"subtotalMicros"`
		Until    time.Time `json:"validUntil"`
	}
	if json.Unmarshal(cost.JSON(), &receipt) != nil {
		return ExitError
	}
	run.outputf("Compute and disk subtotal: USD %d.%06d for %d seconds; quote valid until %s", receipt.Subtotal/1000000, receipt.Subtotal%1000000, *seconds, receipt.Until.Format(time.RFC3339))
	run.outputf("Incomplete deployment estimate: other service charges and workload assumptions remain unpriced. This subtotal cannot authorize apply or establish compliance with the monthly cost ceiling.")
	return ExitOK
}

// Pricing receipts retain subsecond acquisition times. Truncating the output
// clock could make a fresh receipt appear to come from the future.
func (run *invocation) costTime(notBefore time.Time) (time.Time, error) {
	now := run.environment.Now().UTC()
	if now.IsZero() || (!notBefore.IsZero() && now.Before(notBefore)) {
		return time.Time{}, errors.New("pricing clock unavailable or moved backward")
	}
	return now, nil
}

func (run *invocation) writeProvisioningCombinedCost(compute, nat []byte, seconds int64, asJSON bool) int {
	totalCost, err := sumProvisioningCostComponents(seconds, map[string][]byte{"computeAndDisks": compute, "publicNAT": nat})
	if err != nil || len(nat) == 0 {
		return ExitError
	}
	total, until := totalCost.Subtotal, totalCost.Until

	if asJSON {
		return run.writeJSON(struct {
			Schema   string          `json:"schema"`
			Plan     string          `json:"planSha256"`
			Complete bool            `json:"completeDeploymentEstimate"`
			Scope    string          `json:"scope"`
			Currency string          `json:"currency"`
			Seconds  int64           `json:"seconds"`
			Subtotal int64           `json:"subtotalMicros"`
			Until    time.Time       `json:"validUntil"`
			Compute  json.RawMessage `json:"computeAndDisks"`
			NAT      json.RawMessage `json:"publicNAT"`
		}{"PlannedComputeAndNATCostV1", totalCost.Plan, false, "compute-disks-and-public-nat-only", "USD", seconds, total, until, compute, nat})
	}
	run.outputf("Compute, disk and public NAT subtotal: USD %d.%06d for %d seconds; quote valid until %s", total/1000000, total%1000000, seconds, until.Format(time.RFC3339))
	run.outputf("NAT quantities are explicit forecast assumptions, not observed allocation. Incomplete deployment estimate: outbound transfer, backup storage, replication, logging, secrets and other services remain unpriced. This subtotal cannot authorize apply or establish compliance with the monthly cost ceiling.")
	return ExitOK
}

// Inputs are receipts from fresh opaque provider results, never imported files.
func (run *invocation) writeProvisioningStorageCost(compute, nat, storage, copyCost []byte, seconds int64, asJSON bool, optionalServices ...[]byte) int {
	if len(optionalServices) > 7 {
		return ExitError
	}
	var services, monitoring, archive, internet, networkLogs, transfer, restore []byte
	if len(optionalServices) >= 1 {
		services = optionalServices[0]
	}
	if len(optionalServices) >= 2 {
		monitoring = optionalServices[1]
	}
	if len(optionalServices) >= 3 {
		archive = optionalServices[2]
	}
	if len(optionalServices) >= 4 {
		internet = optionalServices[3]
	}
	if len(optionalServices) >= 5 {
		networkLogs = optionalServices[4]
	}
	if len(optionalServices) >= 6 {
		transfer = optionalServices[5]
	}
	if len(optionalServices) == 7 {
		restore = optionalServices[6]
	}
	if len(restore) == 0 && len(transfer) == 0 && len(storage) == 0 && len(networkLogs) == 0 && len(internet) == 0 && len(services) == 0 && len(monitoring) == 0 && len(archive) == 0 {
		return ExitError
	}

	totalCost, err := sumProvisioningCostComponents(seconds, map[string][]byte{
		"computeAndDisks": compute, "publicNAT": nat, "storage": storage, "backupCopy": copyCost,
		"protectionServices": services, "monitoring": monitoring, "auditArchive": archive,
		"premiumInternet": internet, "networkLogs": networkLogs, "computeTransfer": transfer, "restoreCapacity": restore,
	})
	if err != nil {
		return ExitError
	}
	total, until := totalCost.Subtotal, totalCost.Until
	schema := "PlannedInfrastructureAndStorageCostV1"
	scope := "compute-disks-standard-storage-and-optional-public-nat"
	if len(storage) == 0 {
		scope = "compute-disks-and-optional-public-nat"
	}
	if len(services) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-logging-secret-manager"
	}
	if len(monitoring) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-monitoring-bytes-queries"
	}
	if len(archive) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-audit-archive"
	}
	if len(internet) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-premium-internet"
	}
	if len(networkLogs) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-network-logs"
	}
	if len(transfer) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-private-compute-transfer"
	}
	if len(restore) > 0 {
		schema = "PlannedInfrastructureAndServicesCostV1"
		scope += "-and-restore-compute-disks"
	}
	if len(copyCost) > 0 {
		scope += "-and-dr-copy"
	}
	if asJSON {
		return run.writeJSON(struct {
			Schema      string          `json:"schema"`
			Plan        string          `json:"planSha256"`
			Complete    bool            `json:"completeDeploymentEstimate"`
			Scope       string          `json:"scope"`
			Currency    string          `json:"currency"`
			Seconds     int64           `json:"seconds"`
			Subtotal    int64           `json:"subtotalMicros"`
			Until       time.Time       `json:"validUntil"`
			Compute     json.RawMessage `json:"computeAndDisks"`
			NAT         json.RawMessage `json:"publicNAT,omitempty"`
			Storage     json.RawMessage `json:"storage,omitempty"`
			Copy        json.RawMessage `json:"backupCopy,omitempty"`
			Services    json.RawMessage `json:"protectionServices,omitempty"`
			Monitoring  json.RawMessage `json:"monitoring,omitempty"`
			Archive     json.RawMessage `json:"auditArchive,omitempty"`
			Internet    json.RawMessage `json:"premiumInternet,omitempty"`
			Restore     json.RawMessage `json:"restoreCapacity,omitempty"`
			Transfer    json.RawMessage `json:"computeTransfer,omitempty"`
			NetworkLogs json.RawMessage `json:"networkLogs,omitempty"`
		}{schema, totalCost.Plan, false, scope, "USD", seconds, total, until, compute, nat, storage, copyCost, services, monitoring, archive, internet, restore, transfer, networkLogs})
	}
	run.outputf("Compute, disk and requested service subtotal: USD %d.%06d for %d seconds; quote valid until %s", total/1000000, total%1000000, seconds, until.Format(time.RFC3339))
	run.outputf("Workload quantities are explicit forecast assumptions, not observed usage. Include copy/list/metadata operations in bucket forecasts. Incomplete deployment estimate: other transfer routes, other storage classes and other services remain unpriced. This subtotal cannot authorize apply or establish compliance with the monthly cost ceiling.")
	if len(restore) > 0 {
		run.outputf("Restore capacity assumes the reviewed primary VM and disk profile for each isolated target, with separate charged VM/disk lifetimes. Network, Storage operations/downloads, logs, metrics and secrets must be included separately; this is not a lifetime limit or cleanup proof.")
	}
	if len(transfer) > 0 {
		run.outputf("Private VM transfer counts both regional endpoint tariffs and explicit interzone bytes. It does not establish route eligibility or include Storage, internet, VPN or peering charges.")
	}
	if len(networkLogs) > 0 {
		run.outputf("Network log generation is charged before exclusions; storage counts each Logging copy. Additional retention covers only the stated network log capacity. Do not count these bytes again as ordinary logs.")
	} else {
		run.outputf("Network log generation, storage and additional retention are excluded.")
	}
	if len(internet) > 0 {
		run.outputf("Premium internet transfer uses the highest destination tariff for total outbound bytes; no free allowance is assumed. NAT processing, private transfer and network logging are separate charges.")
	}
	if len(archive) > 0 {
		run.outputf("Audit Archive quantities are a separate interval/cohort forecast; lifecycle timing and automatic deletion are not assumed. Do not count the same bytes as both Standard and Archive for the same time.")
	}
	if len(monitoring) == 0 {
		run.outputf("Monitoring charges are also excluded.")
	} else {
		run.outputf("Monitoring covers byte-metered ingestion and query units only; sample ingestion, uptime/synthetic checks and alert-policy charges are excluded.")
	}
	if len(services) == 0 {
		run.outputf("Logging and Secret Manager charges are also excluded.")
	}
	return ExitOK
}
