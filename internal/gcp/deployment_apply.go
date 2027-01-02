// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errDeploymentApply = errors.New("deployment apply stopped; the environment lock and every record are preserved; investigate before any new operation")

// DeploymentApplyOptions are the reviewed inputs of one approved deployment.
// The approval, cost components and host artifacts were independently checked
// by the caller; every stage revalidates them again against the provider.
type DeploymentApplyOptions struct {
	Approval   control.DeploymentApproval
	Cost       DeploymentCostComponents
	Seconds    int64
	Directory  control.StateDirectory
	Holder     control.BootstrapHolderV1
	Version    string
	Executable []byte
	Archive    []byte
	Key        []byte
	Runtime    hosttransport.RuntimePayload
	// The caller must retain ControllerKey for later maintenance. The pin
	// identifies the explicitly selected raw Ed25519 public key.
	ControllerKey       crypto.Signer
	ControllerKeySHA256 string
	// Progress receives the name of each stage before it starts. It is
	// operator output only and never influences control flow.
	Progress func(stage string)
}

// DeploymentApplyResult names the last completed stage, so a stopped apply
// shows exactly where investigation starts. A completion is present only
// after verified activation, quiescence and a recorded lock release.
type DeploymentApplyResult struct {
	Completed           []string
	Monitoring          *DeploymentMonitoring
	DRTransfer          *DeploymentDRTransfer
	ApplicationFirewall *DeploymentApplicationFirewall
	Completion          *DeploymentCompletion
}

// ApplyApprovedDeployment runs the single supported provisioning path under
// one continuous environment lock: control storage and ownership, network,
// identities, firewall, disks, VM, host access, signed host installation,
// data volume, runtime, escrow, protected backup storage, metric grant,
// controller enrollment, initialization with protection and activation, host
// metric descriptors and alert policies, the verified hourly DR mirror, and
// finally terminal closure. It never retries, skips or resumes a stage; any
// failure stops with the lock held and records preserved.
func (c *ReadClient) ApplyApprovedDeployment(ctx context.Context, o DeploymentApplyOptions) (result DeploymentApplyResult, err error) {
	// A long operation reuses recent identity checks (owner decision 2026-10-12).
	c.reuseIdentities()
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || o.Runtime == nil || len(o.Executable) == 0 || len(o.Archive) == 0 || len(o.Key) == 0 || o.Version == "" {
		return result, errDeploymentApply
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, errDeploymentApply
	}
	proof := append([]byte("CtrlDBControllerEnrollmentV1\x00"+o.Approval.Scope().EnvelopeSHA256+"\x00"), nonce[:]...)
	if _, err := controllerkey.Sign(o.ControllerKey, o.ControllerKeySHA256, proof); err != nil || ctx.Err() != nil {
		return result, errDeploymentApply
	}
	// Host installation, enrollment and the host session each open an IAP
	// tunnel. Check the local gcloud before control storage, the lock or any
	// journal exists, so an unusable installation leaves nothing behind.
	if err := c.boundary.pinTunnelAtEntry(ctx); err != nil {
		return result, fmt.Errorf("%w: local gcloud check: %w", errDeploymentApply, err)
	}
	// A recovery's copy runs an hour into the deployment. Check its one extra
	// permission again before anything exists: the plan may be hours old.
	plan, err := o.Approval.ReviewedPlan()
	if err != nil {
		return result, fmt.Errorf("%w: approved plan: %w", errDeploymentApply, err)
	}
	if _, recovers, err := plan.RecoverySource(c.clock().UTC()); err != nil {
		return result, fmt.Errorf("%w: recovery source: %w", errDeploymentApply, err)
	} else if recovers {
		if err := c.CheckRecoveryCopyAccess(ctx, o.Approval.Scope().Account, o.Approval.Scope().Project); err != nil {
			return result, fmt.Errorf("%w: %w", errDeploymentApply, err)
		}
	}
	progress := func(stage string) {
		if o.Progress != nil {
			o.Progress(stage)
		}
	}
	progress("control storage")
	storage, err := createApprovedDeploymentStorage(ctx, c, o.Approval, o.Cost, o.Seconds, o.Directory, o.Holder)
	if err != nil {
		return result, fmt.Errorf("%w: control storage: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "control storage")
	progress("environment ownership")
	owner, err := acquireApprovedStorageOwnership(ctx, storage, o.Holder, o.Version)
	if err != nil {
		return result, fmt.Errorf("%w: environment ownership: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "environment ownership")
	progress("network, router, address and identities")
	r, _, err := owner.createPrerequisites(ctx, true, true)
	if err != nil {
		return result, fmt.Errorf("%w: network and identities: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "network, router, address and identities")
	_, recovering, err := r.provider.plan.RecoverySource(c.clock().UTC())
	if err != nil {
		return result, fmt.Errorf("%w: recovery source: %w", errDeploymentApply, err)
	}
	stages := []struct {
		name string
		run  func(context.Context) ([]byte, error)
	}{
		{"administrative firewall", r.createAdminFirewall},
		{"boot and data disks", r.createDisks},
		{"private VM", r.createInstance},
		{"host resource access", func(ctx context.Context) ([]byte, error) { return r.createHostAccess(ctx, o.Executable) }},
		{"signed host installation", func(ctx context.Context) ([]byte, error) {
			return r.installHost(ctx, o.Executable, o.Archive, o.Key)
		}},
		{"data volume", r.prepareVolume},
		{"host runtime", func(ctx context.Context) ([]byte, error) { return r.stageRuntime(ctx, o.Runtime) }},
		{"credential escrow", r.createEscrow},
		{"protected backup storage", r.createBackupStorage},
		{"recovery copy", r.copyRecoveryBackup},
		{"host metric grant", r.createHostMetrics},
		{"controller enrollment", func(ctx context.Context) ([]byte, error) {
			return r.enrollHost(ctx, o.ControllerKey, o.ControllerKeySHA256)
		}},
	}
	for _, stage := range stages {
		if stage.name == "recovery copy" && !recovering {
			continue
		}
		progress(stage.name)
		if _, err := stage.run(ctx); err != nil {
			return result, fmt.Errorf("%w: %s: %w", errDeploymentApply, stage.name, err)
		}
		result.Completed = append(result.Completed, stage.name)
	}
	progress("initialization, protection and activation")
	if _, err := r.runHostSession(ctx); err != nil {
		return result, fmt.Errorf("%w: initialization, protection and activation: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "initialization, protection and activation")
	progress("host metrics and alert policies")
	monitoring, err := r.installMonitoring(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: host metrics and alert policies: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "host metrics and alert policies")
	result.Monitoring = &monitoring
	progress("independent DR copy")
	dr, err := r.createDRTransfer(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: independent DR copy: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "independent DR copy")
	result.DRTransfer = &dr
	progress("application firewall")
	firewall, err := r.createApplicationFirewall(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: application firewall: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "application firewall")
	result.ApplicationFirewall = &firewall
	progress("closure and lock release")
	completion, err := r.completeDeployment(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: closure: %w", errDeploymentApply, err)
	}
	result.Completed = append(result.Completed, "closure and lock release")
	result.Completion = &completion
	return result, nil
}
