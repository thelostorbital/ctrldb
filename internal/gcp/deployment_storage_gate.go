// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errDeploymentBackupPermissions = errors.New("deployment prerequisite failed: operator deny-policy create/get/list permissions could not be verified; no deployment resources created")

// Check this prerequisite before creating even the bootstrap buckets. Project
// Owner does not itself grant deny-policy creation. The later per-operation
// checks remain necessary because permissions can change during provisioning.
func (g *approvedDeploymentStorageGate) verifyBackupPermissions(ctx context.Context, runtime sdkRuntime) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	fail := func() error { g.failed = true; return errDeploymentBackupPermissions }
	if !g.current(ctx, g.approval) {
		return fail()
	}
	scope := g.approval.Scope()
	common, _, err := g.read.readSDKIdentity(ctx, runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return fail()
	}
	reader, err := g.read.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return fail()
	}
	probe, ok := backupStorageProbe("backup-deny", scope.Account, scope.Project, "", "")
	if !ok {
		return fail()
	}
	decisions := make([]backupAccessDecision, 0, 3)
	for _, permission := range []string{"iam.denypolicies.create", "iam.denypolicies.get", "iam.denypolicies.list"} {
		probe.Permission = permission
		decision, err := reader.readDecision(ctx, backupAccessProbe{Probe: probe, Expectation: backupAccessGranted})
		if err != nil || !g.current(ctx, g.approval) {
			return fail()
		}
		decisions = append(decisions, decision)
	}
	if g.journal.write("backup-permissions-verified", struct {
		ApprovalSHA256, ProjectNumber string
		ObservedAt                    time.Time
		Decisions                     []backupAccessDecision
	}{scope.EnvelopeSHA256, common.projectNumber, g.last, decisions}) != nil || !g.current(ctx, g.approval) {
		return fail()
	}
	return nil
}

// This gate admits only the two bootstrap buckets and owner election, under
// explicit retained-on-failure consent. It cannot lock retention, create later
// resources, release a lease, or convert saved pricing into provider evidence.
type approvedDeploymentStorageGate struct {
	mu            sync.Mutex
	pricingGate   chan struct{}
	priceSequence uint32
	estimate      int64
	priceRecord   string
	read          *ReadClient
	approval      control.DeploymentApproval
	parts         DeploymentCostComponents
	seconds       int64
	guard         deploymentDeletionGuardRequest
	journal       *deploymentWriteJournalFiles
	last, until   time.Time
	failed        bool
}

func newApprovedDeploymentStorageGate(c *ReadClient, a control.DeploymentApproval, parts DeploymentCostComponents, seconds int64, directory control.StateDirectory) (*approvedDeploymentStorageGate, error) {
	fail := func() (*approvedDeploymentStorageGate, error) { return nil, errAuditBucketInsert }
	if c == nil || c.clock == nil || c.boundary == nil || c.evidenceTTL <= 0 {
		return fail()
	}
	at := c.clock().UTC()
	consent, ok := a.StorageConsent()
	if !ok || !a.ValidAt(at) {
		return fail()
	}
	review, err := parts.ReviewApproval(a, seconds, at)
	if err != nil {
		return fail()
	}
	var cost struct {
		Forecast struct {
			ProjectNumber string
			ValidUntil    time.Time
		} `json:"forecast"`
	}
	var approvedCost struct{ SubtotalMicros int64 }
	if json.Unmarshal(a.CostReviewJSON(), &approvedCost) != nil || approvedCost.SubtotalMicros < 0 {
		return fail()
	}
	var policy deploymentDeletionGuardWire
	if json.Unmarshal(review, &cost) != nil || json.Unmarshal(consent.GuardPolicy, &policy) != nil {
		return fail()
	}
	id := policy.Name[strings.LastIndex(policy.Name, "/")+1:]
	guard := deploymentDeletionGuardRequest{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: cost.Forecast.ProjectNumber, PolicyID: id, Original: bytes.Clone(consent.GuardPolicy)}
	if _, err := parseDeploymentDeletionGuard(guard.Original, guard, at); err != nil {
		return fail()
	}
	checked, err := control.NewStateDirectory(directory.Path())
	if err != nil {
		return fail()
	}
	info, err := os.Lstat(checked.Path())
	if err != nil {
		return fail()
	}
	journal := &deploymentWriteJournalFiles{directory: checked, directoryInfo: info, prefix: "deployment-storage-admission-" + a.Scope().OperationID, records: map[string]deploymentLockJournalFile{}}
	if journal.write("review", struct{ Approval, FreshCost json.RawMessage }{a.JSON(), review}) != nil {
		return fail()
	}
	now := c.clock().UTC()
	if now.Before(at) || !a.ValidAt(now) || !now.Before(cost.Forecast.ValidUntil) || !journal.unchanged() {
		return fail()
	}
	return &approvedDeploymentStorageGate{pricingGate: make(chan struct{}, 1), read: c, approval: a, parts: parts, seconds: seconds, estimate: approvedCost.SubtotalMicros, priceRecord: "review", guard: guard, journal: journal, last: now, until: cost.Forecast.ValidUntil}, nil
}

func (g *approvedDeploymentStorageGate) current(ctx context.Context, a control.DeploymentApproval) bool {
	if g == nil || g.failed || ctx == nil || ctx.Err() != nil || !bytes.Equal(a.JSON(), g.approval.JSON()) {
		return false
	}
	at := g.read.clock().UTC()
	if at.Before(g.last) || !at.Before(g.until) || !a.ValidAt(at) || !g.journal.unchanged() {
		g.failed = true
		return false
	}
	if _, err := g.parts.ReviewApproval(a, g.seconds, at); err != nil {
		g.failed = true
		return false
	}
	g.last = at
	return true
}
func (g *approvedDeploymentStorageGate) receipt(stage string, until time.Time) ([]byte, time.Time, error) {
	raw, err := json.Marshal(struct {
		Schema, Stage, ApprovalSHA256, ReviewSHA256, GuardSHA256, FailureDisposition, CostRecord, CostRecordSHA256 string
		ValidUntil                                                                                                 time.Time
	}{"DeploymentStorageAdmissionV1", stage, g.approval.Scope().EnvelopeSHA256, backupHash(g.journal.records["review"].data), backupHash(g.guard.Original), "retain-original-bootstrap-buckets-for-investigation", g.priceRecord, backupHash(g.journal.records[g.priceRecord].data), until})
	if err != nil {
		g.failed = true
		return nil, time.Time{}, errAuditBucketInsert
	}
	return raw, until, nil
}
func (g *approvedDeploymentStorageGate) RevalidateAuditCreation(ctx context.Context, a control.DeploymentApproval, p deploymentBucketCreationPrerequisites) ([]byte, time.Time, error) {
	if g == nil {
		return nil, time.Time{}, errAuditBucketInsert
	}
	if _, err := g.refreshPrices(ctx, a, false); err != nil {
		return nil, time.Time{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	fail := func() ([]byte, time.Time, error) { g.failed = true; return nil, time.Time{}, errAuditBucketInsert }
	if !g.current(ctx, a) || !p.freshFor(a, g.last) || p.request.ResourceID != "audit" || p.projectNumber != g.guard.ProjectNumber {
		return fail()
	}
	observed, err := g.read.observeDeploymentDeletionGuard(ctx, g.guard)
	if err != nil || !g.current(ctx, a) || !p.freshFor(a, g.last) {
		return fail()
	}
	until := g.until
	for _, v := range []time.Time{p.validUntil, observed.validUntil, a.ValidUntil()} {
		if v.Before(until) {
			until = v
		}
	}
	if !g.last.Before(until) {
		return fail()
	}
	return g.receipt("audit-create", until)
}
func (g *approvedDeploymentStorageGate) RevalidateAuditOwner(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, name control.AuditObjectName, content []byte) (deploymentAuditOwnerAccess, []byte, time.Time, error) {
	if g == nil {
		return deploymentAuditOwnerAccess{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
	}
	if _, err := g.refreshPrices(ctx, a, false); err != nil {
		return deploymentAuditOwnerAccess{}, nil, time.Time{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	fail := func() (deploymentAuditOwnerAccess, []byte, time.Time, error) {
		g.failed = true
		return deploymentAuditOwnerAccess{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
	}
	if !g.current(ctx, a) {
		return fail()
	}
	expected, err := creation.ValidateOwnerIntent(a, content, g.last)
	if err != nil || expected.String() != name.String() {
		return fail()
	}
	access, err := g.read.observeCreatedAuditOwnerAccess(ctx, a, creation, content, g.guard)
	if err != nil || !g.current(ctx, a) || !access.freshFor(a, access.original, name.String(), content, g.guard, g.last) {
		return fail()
	}
	until := g.until
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	if !g.last.Before(until) {
		return fail()
	}
	raw, until, err := g.receipt("audit-owner-and-control-create", until)
	return access, raw, until, err
}

// The connected result keeps the same admission and original creation custody
// together for lease acquisition. It has no saved-document constructor.
type approvedDeploymentStorage struct {
	control.DeploymentControlBucketCreationEvidence
	gate *approvedDeploymentStorageGate
}

// One private entry point connects the concrete gate and all original-custody
// controllers. Later provisioning/lease stages must be connected before any
// public apply command can call this. No test or CLI can supply a permissive
// replacement gate through this path.
func createApprovedDeploymentStorage(ctx context.Context, c *ReadClient, runtime sdkRuntime, a control.DeploymentApproval, parts DeploymentCostComponents, seconds int64, directory control.StateDirectory, holder control.BootstrapHolderV1) (approvedDeploymentStorage, error) {
	fail := func() (approvedDeploymentStorage, error) {
		return approvedDeploymentStorage{}, errAuditBucketInsert
	}
	// Every apply starts here; it reuses recent identity checks from now on.
	c.reuseIdentities()
	if ctx == nil || ctx.Err() != nil || c == nil || !runtime.matches(c.boundary) {
		return fail()
	}
	gate, err := newApprovedDeploymentStorageGate(c, a, parts, seconds, directory)
	if err != nil {
		return fail()
	}
	if err := gate.verifyBackupPermissions(ctx, runtime); err != nil {
		return approvedDeploymentStorage{}, err
	}
	audit, err := newDeploymentAuditBucketProvider(c, runtime, gate)
	if err != nil {
		return fail()
	}
	election, err := newDeploymentAuditOwnerProvider(c, runtime, gate)
	if err != nil {
		return fail()
	}
	bucket, err := newDeploymentControlBucketProvider(election)
	if err != nil {
		return fail()
	}
	creation, err := control.CreateDeploymentStorage(ctx, control.DeploymentStorageOptions{Clock: c.clock, Approval: a, Directory: directory, Holder: holder, Audit: audit, Election: election, Control: bucket})
	if err != nil {
		return approvedDeploymentStorage{}, err
	}
	if gate.journal.write("creation", json.RawMessage(creation.JSON())) != nil {
		return fail()
	}
	return approvedDeploymentStorage{creation, gate}, nil
}

var _ deploymentStorageGate = (*approvedDeploymentStorageGate)(nil)
