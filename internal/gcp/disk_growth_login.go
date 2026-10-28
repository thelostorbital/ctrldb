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

type diskGrowthLoginAdmission struct {
	approvalSHA, sourceSHA string
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthLoginAdmission) JSON() []byte { return bytes.Clone(v.document) }
func (v diskGrowthLoginAdmission) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	return b.matchesApproval(a, now) && len(v.document) > 0 && v.approvalSHA == a.Scope().EnvelopeSHA256 && v.sourceSHA == b.sourceSHA && !now.Before(v.observedAt) && now.Before(v.validUntil)
}

type growthLoginReads struct {
	identity   func(context.Context) (string, error)
	instance   func(context.Context) ([]byte, error)
	permission func(context.Context, sdkIAMContextTarget) ([]byte, error)
}

// Current full VM configuration proves the attached service account and trusted
// boot settings. Both complete permission passes must grant login, serial-key
// observation and actAs on that original account; unknown policy is a refusal.
func observeGrowthLogin(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, clock func() time.Time, ttl time.Duration, read growthLoginReads) (diskGrowthLoginAdmission, error) {
	fail := func() (diskGrowthLoginAdmission, error) { return diskGrowthLoginAdmission{}, errOSLoginCertificate }
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > time.Minute || read.identity == nil || read.instance == nil || read.permission == nil {
		return fail()
	}
	started := clock().UTC()
	if !b.matchesApproval(a, started) {
		return fail()
	}
	until := started.Add(ttl)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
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
		target := sdkIAMContextTarget{Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Probe: IAMProbe{StepID: "disk-growth-login", Principal: s.inputs.Account, Permission: p.permission, Expected: IAMDecisionGranted, ResourceName: p.resource, FullResourceName: "//" + p.service + "/" + p.resource, ResourceService: p.service, ResourceType: p.service + "/" + p.kind}}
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
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && b.matchesApproval(a, now)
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
		Schema, ApprovalSHA256, SourceSHA256, ProjectNumber string
		Instance                                            json.RawMessage
		Targets                                             []sdkIAMContextTarget
		Decisions                                           []backupAccessDecision
		ObservedAt, CompletedAt, ValidUntil                 time.Time
	}{"DiskGrowthLoginAdmissionV1", a.Scope().EnvelopeSHA256, b.sourceSHA, s.number, previous, targets, decisions, started, last, until})
	if err != nil || !current() {
		return fail()
	}
	return diskGrowthLoginAdmission{a.Scope().EnvelopeSHA256, b.sourceSHA, started, until, document}, nil
}

func (c *ReadClient) readDiskGrowthLogin(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval) (diskGrowthLoginAdmission, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !b.matchesApproval(a, c.clock().UTC()) {
		return diskGrowthLoginAdmission{}, errOSLoginCertificate
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return diskGrowthLoginAdmission{}, err
	}
	s := b.source
	common := commandContext{account: s.inputs.Account, project: s.inputs.Project, zone: s.host.Zone}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	// Signing admission must freshly bracket both IAM passes with the
	// original project identity and full VM configuration, even during reuse.
	return observeGrowthLogin(withFreshReads(ctx), b, a, c.clock, min(c.evidenceTTL, time.Minute), growthLoginReads{
		identity: func(ctx context.Context) (string, error) {
			identity, _, err := c.readSDKIdentity(ctx, runtime, common)
			return identity.projectNumber, err
		},
		instance: func(ctx context.Context) ([]byte, error) {
			return c.run(ctx, "growth login original VM", hostDiskArguments(common, "instances", s.host.Instance.ID, instanceReadbackProjection))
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
				return nil, errOSLoginCertificate
			}
			return bytes.Clone(raw.Stdout), nil
		},
	})
}
