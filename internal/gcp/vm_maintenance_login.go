// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var errVMMaintenanceLogin = errors.New("original VM login admission requires fresh approved identity and permissions")

type originalVMMaintenanceLoginAdmission struct {
	approvalSHA, sourceSHA, reviewSHA string
	observedAt, validUntil            time.Time
	document                          []byte
}

func (v originalVMMaintenanceLoginAdmission) JSON() []byte { return bytes.Clone(v.document) }
func (v originalVMMaintenanceLoginAdmission) matches(h *originalVMMaintenanceHistory, a control.DeploymentApproval, now time.Time) bool {
	return originalMaintenanceLoginMatches(h, a, now) && len(v.document) > 0 && v.approvalSHA == a.Scope().EnvelopeSHA256 && v.sourceSHA == h.basis.sourceSHA && v.reviewSHA == h.digest && !now.Before(v.observedAt) && now.Before(v.validUntil)
}

// Current full VM configuration proves the attached service account and trusted
// boot settings. Both complete permission passes must grant login, serial-key
// observation and actAs on that original account; unknown policy is a refusal.
func observeOriginalVMMaintenanceLogin(ctx context.Context, h *originalVMMaintenanceHistory, a control.DeploymentApproval, clock func() time.Time, ttl time.Duration, read growthLoginReads) (originalVMMaintenanceLoginAdmission, error) {
	fail := func() (originalVMMaintenanceLoginAdmission, error) {
		return originalVMMaintenanceLoginAdmission{}, errVMMaintenanceLogin
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > time.Minute || read.identity == nil || read.instance == nil || read.permission == nil {
		return fail()
	}
	started := clock().UTC()
	if !originalMaintenanceLoginMatches(h, a, started) {
		return fail()
	}
	b := h.basis
	until := started.Add(ttl)
	for _, bound := range []time.Time{a.ValidUntil(), h.review.ValidUntil, b.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	s := b.source
	vm := "projects/" + s.inputs.Project + "/zones/" + s.host.Zone + "/instances/" + s.host.Instance.ID
	sa := "projects/" + s.inputs.Project + "/serviceAccounts/" + s.inputs.ServiceAccount
	var targets []sdkIAMContextTarget
	for _, p := range []struct{ permission, resource, service, kind string }{
		{"compute.instances.osAdminLogin", vm, "compute.googleapis.com", "Instance"},
		{"compute.instances.getSerialPortOutput", vm, "compute.googleapis.com", "Instance"},
		{"iam.serviceAccounts.actAs", sa, "iam.googleapis.com", "ServiceAccount"},
	} {
		target := sdkIAMContextTarget{Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Probe: IAMProbe{StepID: "vm-maintenance-login", Principal: s.inputs.Account, Permission: p.permission, Expected: IAMDecisionGranted, ResourceName: p.resource, FullResourceName: "//" + p.service + "/" + p.resource, ResourceService: p.service, ResourceType: p.service + "/" + p.kind}}
		if !target.valid() {
			return fail()
		}
		targets = append(targets, target)
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && originalMaintenanceLoginMatches(h, a, now)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != s.number || !current() {
		return fail()
	}
	var previous []byte
	var decisions []backupAccessDecision
	for pass := 0; pass < 2; pass++ {
		raw, err := read.instance(ctx)
		if err != nil || !current() {
			return fail()
		}
		canonical, identity, err := matchInstanceReadback(raw, s.instance, last)
		if err != nil || identity != s.host.Instance || pass > 0 && !bytes.Equal(canonical, previous) {
			return fail()
		}
		previous = canonical
		for i, target := range targets {
			raw, err := read.permission(ctx, target)
			if err != nil || !current() {
				return fail()
			}
			decision, err := parseBackupAccessDecision(raw, target, backupAccessGranted)
			if err != nil || pass > 0 && decision != decisions[i] {
				return fail()
			}
			if pass == 0 {
				decisions = append(decisions, decision)
			}
		}
	}
	number, err = read.identity(ctx)
	if err != nil || number != s.number || !current() {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema, ApprovalSHA256, SourceSHA256, ReviewSHA256, ProjectNumber string
		Instance                                                          json.RawMessage
		Targets                                                           []sdkIAMContextTarget
		Decisions                                                         []backupAccessDecision
		ObservedAt, CompletedAt, ValidUntil                               time.Time
	}{"OriginalVMMaintenanceLoginAdmissionV1", a.Scope().EnvelopeSHA256, b.sourceSHA, h.digest, s.number, previous, targets, decisions, started, last, until})
	if err != nil || !current() {
		return fail()
	}
	return originalVMMaintenanceLoginAdmission{a.Scope().EnvelopeSHA256, b.sourceSHA, h.digest, started, until, document}, nil
}

func (c *ReadClient) readOriginalVMMaintenanceLogin(ctx context.Context, h *originalVMMaintenanceHistory, a control.DeploymentApproval) (originalVMMaintenanceLoginAdmission, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !originalMaintenanceLoginMatches(h, a, c.clock().UTC()) {
		return originalVMMaintenanceLoginAdmission{}, errVMMaintenanceLogin
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return originalVMMaintenanceLoginAdmission{}, err
	}
	s := h.basis.source
	common := commandContext{account: s.inputs.Account, project: s.inputs.Project, zone: s.host.Zone}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	// Both identity and full-instance passes must reach the provider.
	return observeOriginalVMMaintenanceLogin(withFreshReads(ctx), h, a, c.clock, min(c.evidenceTTL, time.Minute), growthLoginReads{
		identity: func(ctx context.Context) (string, error) {
			// Signing admission must not reuse a snapshot from earlier reads.
			identity, _, err := c.readSDKIdentity(withFreshReads(ctx), runtime, common)
			return identity.projectNumber, err
		},
		instance: func(ctx context.Context) ([]byte, error) {
			return c.run(ctx, "maintenance login original VM", hostDiskArguments(common, "instances", s.host.Instance.ID, instanceReadbackProjection))
		},
		permission: func(ctx context.Context, t sdkIAMContextTarget) ([]byte, error) {
			// Never reuse earlier IAM evaluations for signing admission.
			var raw runner.Result
			var err error
			if c.googleIdentity != nil {
				reader := backupAccessReader{client: c, request: request, runtime: runtime}
				raw, err = reader.googleContextIAM(ctx, t)
			} else {
				raw, err = c.boundary.runSDKIAMContext(ctx, request, runtime, t)
			}
			if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
				return nil, errVMMaintenanceLogin
			}
			return bytes.Clone(raw.Stdout), nil
		},
	})
}

// This admission is bound to an approved VM review, not to the historical
// provisioning consent or to a review draft. It grants no certificate itself.
func originalMaintenanceLoginMatches(h *originalVMMaintenanceHistory, a control.DeploymentApproval, now time.Time) bool {
	if h == nil || !a.ValidAt(now) || !h.current(now) || backupHash(a.PlanJSON()) != h.digest {
		return false
	}
	_, err := a.ReviewedVMMaintenance()
	return err == nil
}
