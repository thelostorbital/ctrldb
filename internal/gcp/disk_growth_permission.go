// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type diskGrowthPermission struct {
	document               []byte
	approvalSHA            string
	observedAt, validUntil time.Time
}

func (p diskGrowthPermission) JSON() []byte { return bytes.Clone(p.document) }

// This proves only permission and current attachment/capacity. The execution
// gate must additionally match historical custody, recovery, costs and guest
// volume identity. Serialized evidence cannot recreate this private receipt.
func (p diskGrowthPermission) matches(a control.DeploymentApproval, now time.Time) bool {
	return len(p.document) > 0 && p.approvalSHA == a.Scope().EnvelopeSHA256 && a.ValidAt(now) && iamValidUTC(now) && !now.Before(p.observedAt) && now.Before(p.validUntil)
}

type growthPermissionReads struct {
	capacity   func(context.Context, HostDiskTarget) (HostDiskCapacityBinding, error)
	permission func(context.Context, sdkIAMContextTarget) ([]byte, error)
}

func observeGrowthPermission(ctx context.Context, a control.DeploymentApproval, clock func() time.Time, ttl time.Duration, reads growthPermissionReads) (diskGrowthPermission, error) {
	fail := func(stage string) (diskGrowthPermission, error) {
		return diskGrowthPermission{}, refusalError{errDiskResize, stage}
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > credentialCheckLifetime || reads.capacity == nil || reads.permission == nil {
		return fail("inputs")
	}
	started := clock().UTC()
	r, err := a.ReviewedDiskGrowth()
	if err != nil || !iamValidUTC(started) || !a.ValidAt(started) {
		return fail("approval")
	}
	host := HostDiskTarget{Account: r.Account, Project: r.Project, Zone: r.Zone,
		Instance: ComputeIdentity(r.Instance), Boot: HostDiskIdentity{ComputeIdentity: ComputeIdentity(r.BootDisk), Device: r.BootDisk.Name}, Data: HostDiskIdentity{ComputeIdentity: ComputeIdentity(r.DataDisk), Device: r.DeviceName}}
	boot, data := HostDiskCapacity{r.BootSizeGiB, r.BootType}, HostDiskCapacity{r.OldSizeGiB, r.DataType}
	resource := "projects/" + r.Project + "/zones/" + r.Zone + "/disks/" + r.DataDisk.ID
	// disks.resize uses compute.disks.resize (the method-specific audit/API
	// contract), not a parent-project create check or disks.update substitute.
	target := sdkIAMContextTarget{Account: r.Account, Project: r.Project, ProjectNumber: r.ProjectNumber, Probe: IAMProbe{StepID: "disk-growth", Principal: r.Account, Permission: "compute.disks.resize", Expected: IAMDecisionGranted, ResourceName: resource, FullResourceName: "//compute.googleapis.com/" + resource, ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/Disk"}}
	if !target.valid() || !validHostDiskTarget(host, started) {
		return fail("target")
	}
	until := started.Add(ttl)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until) && a.ValidAt(now)
		previous = now
		return ok
	}
	var decision backupAccessDecision
	for i := 0; i < 2; i++ {
		pass := []string{"first", "second"}[i]
		if !current() {
			return fail(pass + " pass expired")
		}
		capacity, err := reads.capacity(ctx, host)
		switch {
		case err != nil:
			return fail(pass + " capacity read")
		case !current():
			return fail(pass + " capacity expired")
		case !capacity.Matches(host, boot, data, previous) || capacity.Attachment().ObservedAt().Before(started):
			return fail(pass + " capacity mismatch")
		}
		if capacity.Attachment().ValidUntil().Before(until) {
			until = capacity.Attachment().ValidUntil()
		}
		raw, err := reads.permission(ctx, target)
		switch {
		case err != nil:
			return fail(refusalStage(pass+" permission read", err))
		case !current():
			return fail(pass + " permission expired")
		}
		got, err := parseBackupAccessDecision(raw, target, backupAccessGranted)
		switch {
		case err != nil:
			return fail(pass + " permission decision")
		case i > 0 && got != decision:
			return fail("permission changed")
		}
		decision = got
	}
	if !current() {
		return fail("expired")
	}
	raw, err := json.Marshal(struct {
		Schema, ApprovalSHA256              string
		Target                              sdkIAMContextTarget
		Host                                HostDiskTarget
		Boot, Data                          HostDiskCapacity
		Decision                            backupAccessDecision
		ObservedAt, CompletedAt, ValidUntil time.Time
	}{"DiskGrowthPermissionV1", a.Scope().EnvelopeSHA256, target, host, boot, data, decision, started, previous, until})
	if err != nil || !current() {
		return fail("record")
	}
	return diskGrowthPermission{raw, a.Scope().EnvelopeSHA256, started, until}, nil
}

func (c *ReadClient) readDiskGrowthPermission(ctx context.Context, a control.DeploymentApproval) (diskGrowthPermission, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !a.ValidAt(c.clock().UTC()) {
		return diskGrowthPermission{}, refusalError{errDiskResize, "client"}
	}
	ttl := c.evidenceTTL
	if ttl > credentialCheckLifetime {
		ttl = credentialCheckLifetime
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	// Capacity and permission revalidation must both reach the provider, even
	// when the surrounding long-running operation enables read reuse.
	return observeGrowthPermission(withFreshReads(ctx), a, c.clock, ttl, growthPermissionReads{
		capacity: c.ObserveHostDiskCapacity,
		permission: func(ctx context.Context, target sdkIAMContextTarget) ([]byte, error) {
			// Deliberately bypass read reuse: both evaluations must be new reads.
			var raw runner.Result
			var err error
			reader := backupAccessReader{client: c, request: request}
			raw, err = reader.googleContextIAM(ctx, target)

			switch {
			case err != nil:
				return nil, refusalError{errDiskResize, "provider"}
			case raw.Stderr.String() != "":
				return nil, refusalError{errDiskResize, "diagnostic output"}
			case ctx.Err() != nil:
				return nil, refusalError{errDiskResize, "deadline"}
			}
			return bytes.Clone(raw.Stdout), nil
		},
	})
}
