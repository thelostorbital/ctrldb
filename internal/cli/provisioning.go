// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type ProvisioningObserver interface {
	ObserveProvisioning(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error)
}

// recoveryAccessChecker asks whether the account may copy a lost environment's
// backup into the new deployment's storage.
type recoveryAccessChecker interface {
	CheckRecoveryCopyAccess(ctx context.Context, account, project string) error
}

func (run *invocation) provisioning(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "vm-inspection-review":
			return run.provisioningVMInspectionReview(args[1:])
		case "vm-inspection-approve":
			return run.provisioningVMApprove(args[1:], true)
		case "vm-review-prepare":
			return run.provisioningVMReviewPrepare(args[1:])
		case "vm-restart":
			return run.provisioningVMRestart(args[1:])
		case "vm-approve":
			return run.provisioningVMApprove(args[1:], false)
		}
	}
	if len(args) > 0 && args[0] == "grow-review" {
		return run.provisioningGrowthReview(args[1:])
	}
	if len(args) > 0 && args[0] == "grow-execute" {
		return run.provisioningGrowthExecute(args[1:])
	}
	if len(args) > 0 && args[0] == "grow-approve" {
		return run.provisioningGrowthApprove(args[1:])
	}
	if len(args) > 0 && args[0] == "notification-channels" {
		return run.notificationChannels(args[1:])
	}
	if len(args) > 0 && args[0] == "approve" {
		return run.approveProvisioning(args[1:])
	}
	if len(args) > 0 && args[0] == "check-network" {
		return run.provisioningNetwork(args[1:])
	}
	if len(args) > 0 && args[0] == "check-disks" {
		return run.provisioningDisks(args[1:])
	}
	if len(args) > 0 && args[0] == "cost" {
		return run.provisioningCost(args[1:])
	}
	if len(args) > 0 && args[0] == "apply" {
		return run.provisioningApply(args[1:])
	}
	if len(args) > 0 && args[0] == "close-failed-review" {
		return run.provisioningCloseFailedReview(args[1:])
	}
	if len(args) > 0 && args[0] == "close-failed" {
		return run.provisioningCloseFailed(args[1:])
	}
	if len(args) > 0 && args[0] == "teardown-review" {
		return run.provisioningTeardownReview(args[1:])
	}
	if len(args) > 0 && args[0] == "teardown" {
		return run.provisioningTeardown(args[1:])
	}
	if len(args) > 0 && args[0] == "verify" {
		return run.provisioningVerify(args[1:])
	}
	if len(args) > 0 && args[0] == "restore-review" {
		return run.provisioningRestoreReview(args[1:])
	}
	if len(args) > 0 && args[0] == "recovery-review" {
		return run.provisioningRecoveryReview(args[1:])
	}
	if len(args) > 0 && args[0] == "restore" {
		return run.provisioningRestore(args[1:])
	}
	if len(args) > 0 && args[0] == "escrow-readers" {
		return run.escrowReaders(args[1:])
	}
	if len(args) > 0 && args[0] == "escrow-audit" {
		return run.escrowAudit(args[1:])
	}
	if len(args) > 0 && args[0] == "show" {
		return run.showProvisioning(args[1:])
	}
	if len(args) == 0 || (args[0] != "preflight" && args[0] != "inventory" && args[0] != "plan") {
		run.errorf("usage: ctrldb provision <preflight|inventory|plan|show|approve|cost|apply|verify|close-failed-review|close-failed|teardown-review|teardown|restore-review|restore|recovery-review|grow-review|grow-approve|grow-execute|vm-inspection-review|vm-inspection-approve|vm-review-prepare|vm-approve|vm-restart|check-network|check-disks|escrow-readers|escrow-audit|notification-channels>; run ctrldb help for flags")
		return ExitUsage
	}
	set := newFlagSet("provision "+args[0], run.stderr)
	path := set.String("manifest", "", "single-node deployment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit scoped ProvisioningInventoryV2 JSON")
	var planOutput, recoveryPath string
	var executorFlags hostExecutorFlags
	if args[0] == "plan" {
		executorFlags.register(set)
		set.StringVar(&planOutput, "plan-out", "", "create-only local deployment review artifact (not executable)")
		set.StringVar(&recoveryPath, "recovery-source", "", "recovery-review output; the deployment then starts from that backup")
	}
	if err := set.Parse(args[1:]); err != nil || set.NArg() != 0 || *path == "" || *account == "" || (args[0] == "plan" && planOutput == "") {
		return ExitUsage
	}
	document, err := readManifest(*path)
	if err != nil {
		run.errorf("manifest rejected: %v", err)
		return ExitPreconditionFailed
	}
	target, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		run.errorf("provisioning inputs rejected: %v", err)
		return ExitPreconditionFailed
	}
	executor, err := executorFlags.review(run.environment.Context)
	if err != nil {
		run.errorf("host release inputs rejected: %v", err)
		return ExitPreconditionFailed
	}
	var recovery []byte
	if recoveryPath != "" {
		if recovery, err = readLocalArtifact(recoveryPath, 64<<10); err != nil {
			run.errorf("recovery source unreadable: %v", err)
			return ExitPreconditionFailed
		}
	}
	reader := run.providers.Provisioning
	if reader == nil {
		reader, err = run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	observed, err := reader.ObserveProvisioning(ctx, gcp.ProvisioningReadRequest{Account: *account, Configuration: target})
	if err != nil {
		run.errorf("provisioning inventory failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(observed.ObservedAt())
	if err != nil || ctx.Err() != nil || !observed.FreshAt(now) || observed.Account() != *account || observed.Project() != target.Project() || observed.Region() != target.Region() || observed.Zone() != target.Zone() || observed.ManifestSHA256() != target.Revision() {
		run.errorf("provisioning evidence is stale or belongs to another target")
		return ExitPreconditionFailed
	}
	if args[0] == "plan" {
		if off := disabledServices(observed); len(off) != 0 {
			run.errorf("these Google services are off in the project and apply needs them from its first step; run: gcloud services enable %s --project=%s", strings.Join(off, " "), target.Project())
			return ExitPreconditionFailed
		}
		if len(recovery) != 0 {
			access, ok := reader.(recoveryAccessChecker)
			if !ok {
				run.errorf("the recovery's copy permission cannot be checked")
				return ExitPreconditionFailed
			}
			if err := access.CheckRecoveryCopyAccess(ctx, *account, target.Project()); err != nil {
				run.errorf("recovery plan refused: %v", err)
				return ExitPreconditionFailed
			}
		}
		imageRequest, err := provision.BootImageRequest(target, *account)
		if err != nil {
			run.errorf("image inputs rejected: %v", err)
			return ExitPreconditionFailed
		}
		imageReader := run.providers.BootImage
		if imageReader == nil {
			client, err := run.readClient(*executable)
			if err != nil {
				run.errorf("%v", err)
				return ExitPreconditionFailed
			}
			imageReader = bootImageReader{client}
		}
		image, err := imageReader.ObserveBootImage(ctx, imageRequest)
		if err != nil {
			run.errorf("boot image observation failed: %v", err)
			return ExitPreconditionFailed
		}
		imageAt, err := run.sampleTime(now)
		if err != nil || ctx.Err() != nil || image == nil || len(image.SourceJSON()) == 0 || !image.FreshFor(imageRequest, imageAt) || !observed.FreshAt(imageAt) {
			run.errorf("boot image or inventory expired before planning")
			return ExitStalePlan
		}
		metadata, err := run.observeBootMetadata(ctx, *executable, *account, target.Project(), target.Zone())
		if err != nil {
			run.errorf("inherited boot metadata observation failed: %v", err)
			return ExitPreconditionFailed
		}
		metadataAt, err := run.sampleTime(imageAt)
		if err != nil || ctx.Err() != nil || metadata == nil || !metadata.FreshFor(*account, target.Project(), target.Zone(), metadataAt) || !image.FreshFor(imageRequest, metadataAt) || !observed.FreshAt(metadataAt) {
			run.errorf("inherited boot metadata, image or inventory is stale or belongs to another target")
			return ExitStalePlan
		}
		now = metadataAt
		plan, err := provision.Compile(provision.Request{HostExecutor: executor, Configuration: target, Inventory: observed, Account: *account, Now: now, BootImage: image.JSON(), BootMetadata: metadata.JSON(), PublicBootSource: image.SourceJSON(), RecoverySource: recovery})
		if err != nil {
			run.errorf("deployment plan rejected: %v", err)
			return ExitPreconditionFailed
		}
		writeAt, err := run.sampleTime(now)
		if err != nil || ctx.Err() != nil || (!observed.FreshAt(writeAt) || !image.FreshFor(imageRequest, writeAt) || !metadata.FreshFor(*account, target.Project(), target.Zone(), writeAt)) {
			run.errorf("deployment evidence expired before plan write")
			return ExitStalePlan
		}
		if err := writeExclusive(planOutput, plan.JSON()); err != nil {
			run.errorf("write deployment plan: %v", err)
			return ExitError
		}
		if *asJSON {
			return run.writeJSON(json.RawMessage(plan.JSON()))
		}
		run.outputf("saved deployment review plan; creation permission, software pins, cost, custody and execution acceptance remain blocked; this artifact cannot authorize apply")
		return ExitOK
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema         string                     `json:"schema"`
			ManifestSHA256 string                     `json:"manifestSha256"`
			Project        string                     `json:"project"`
			Region         string                     `json:"region"`
			Zone           string                     `json:"zone"`
			ObservedAt     time.Time                  `json:"observedAt"`
			ValidUntil     time.Time                  `json:"validUntil"`
			Revision       string                     `json:"revision"`
			Scope          []observation.ResourceKind `json:"scope"`
			Resources      []observation.Resource     `json:"resources"`
			APIs           []observation.APIService   `json:"apis"`
		}{observation.ProvisioningInventorySchema, target.Revision(), observed.Project(), observed.Region(), observed.Zone(), observed.ObservedAt(), observed.ValidUntil(), observed.Revision(), observation.ProvisioningResourceKinds(), observed.Resources(), observed.APIs()})
	}
	if args[0] == "inventory" {
		run.printInventory(observed)
		return ExitOK
	}
	run.outputf("observed %d resources across %d inventory kinds in %s; valid until %s; readiness and mutation permission remain unverified", len(observed.Resources()), len(observation.ProvisioningResourceKinds()), observed.Project(), observed.ValidUntil().Format(time.RFC3339))
	return ExitOK
}

// disabledServices lists the inventory services that are off. Apply turns on
// the rest of its reviewed list only after it has created its first buckets.
func disabledServices(v observation.ProvisioningInventory) []string {
	var off []string
	for _, service := range v.APIs() {
		if service.State != observation.APIEnabled {
			off = append(off, service.Name)
		}
	}
	return off
}
