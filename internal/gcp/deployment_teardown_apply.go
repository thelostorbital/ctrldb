// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// TeardownReviewOptions name the completed disposable apply to review.
type TeardownReviewOptions struct {
	Directory        control.StateDirectory
	ApplyOperationID string
	OperationID      string
}

// TeardownReviewObservation is one reviewed resource with its current state,
// for operator display only; execution re-reads everything.
type TeardownReviewObservation struct {
	Resource provision.TeardownResource `json:"resource"`
	State    string                     `json:"state"`
}

// ReviewDisposableTeardown builds the canonical teardown review of one
// completed disposable apply from its own records and a read-only
// observation of every recorded resource. A foreign identity at a recorded
// name refuses. It mutates nothing and authorizes nothing.
func (c *ReadClient) ReviewDisposableTeardown(ctx context.Context, o TeardownReviewOptions) ([]byte, []TeardownReviewObservation, error) {
	fail := func() ([]byte, []TeardownReviewObservation, error) { return nil, nil, errTeardown }
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	raw, err := o.Directory.ReadRecord("deployment-approval-"+o.ApplyOperationID+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail()
	}
	apply, err := control.ParseDeploymentApproval(raw)
	if err != nil || apply.WorkflowID() != domain.ProvisioningWorkflowID || apply.Scope().OperationID != o.ApplyOperationID {
		return fail()
	}
	var plan struct {
		Manifest struct {
			Metadata struct {
				Class string `json:"class"`
			} `json:"metadata"`
		} `json:"manifest"`
	}
	number, err := apply.ReviewedProjectNumber()
	if err != nil || json.Unmarshal(apply.PlanJSON(), &plan) != nil || plan.Manifest.Metadata.Class != "disposable" {
		return fail()
	}
	inventory, protected, err := readTeardownInventory(o.Directory, o.ApplyOperationID)
	if err != nil {
		return nil, nil, err
	}
	scope := apply.Scope()
	creation, err := o.Directory.ReadRecord("deployment-storage-admission-"+o.ApplyOperationID+".creation.json", control.MaxEnvelopeBytes+(1<<20))
	if err != nil {
		return fail()
	}
	original, err := controlSubmissionFromCreation(creation, apply, apply.ValidUntil().Add(-time.Nanosecond))
	if err != nil {
		return fail()
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return fail()
	}
	read := c.teardownReader(ctx, runtime)
	base := teardownTarget{Account: scope.Account, Project: scope.Project}
	var observed []TeardownReviewObservation
	for _, r := range inventory {
		target, err := teardownReadTarget(base, r)
		if err != nil {
			return fail()
		}
		o, err := read(target)
		if err != nil {
			return fail()
		}
		if o.Exists && (r.Kind == "compute-instance" || r.Kind == "compute-instance-protection") {
			if teardownInstanceDisks(read, base, r, inventory, o.Resource) != nil {
				return fail()
			}
		}
		current, err := teardownIdentify(r, o)
		if err != nil {
			return fail()
		}
		state := "present"
		if r.Kind == "compute-instance-protection" {
			state = "already-disabled"
			if current.protected {
				state = "will-disable-protection"
			}
		}
		if !current.present {
			state = "absent"
		}
		observed = append(observed, TeardownReviewObservation{r, state})
	}
	at := c.clock().UTC()
	review := provision.TeardownReview{
		Schema: "TeardownReviewV1", Class: "disposable", Account: scope.Account, Project: scope.Project, ProjectNumber: number,
		Environment: scope.Environment, ApplyOperationID: scope.OperationID, OperationID: o.OperationID,
		ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: approvedAt(apply), ApplyPlan: apply.PlanJSON(),
		CreatedAt: at, ValidUntil: at.Add(provision.TeardownReviewValidity), Resources: inventory,
		Retained: []provision.TeardownRetained{
			{Name: original.original.Identity.Name, Reason: "permanent control storage holding the released lock and operation records"},
			{Name: "audit storage", Reason: "permanent audit storage with a locked retention policy"},
			{Name: "enabled Google APIs", Reason: "never disabled by CtrlDB"},
		},
	}
	review.Retained = append(review.Retained, protected...)
	encoded, err := json.Marshal(review)
	if err != nil {
		return fail()
	}
	if _, err := provision.ParseTeardownReview(encoded); err != nil {
		return nil, nil, err
	}
	return encoded, observed, nil
}

func approvedAt(a control.DeploymentApproval) time.Time {
	var record struct {
		ApprovedAt time.Time `json:"approvedAt"`
	}
	_ = json.Unmarshal(a.JSON(), &record)
	return record.ApprovedAt.UTC()
}

func (c *ReadClient) teardownReader(ctx context.Context, runtime sdkRuntime) func(teardownTarget) (teardownObservation, error) {
	return func(t teardownTarget) (teardownObservation, error) {
		if c.googleIdentity != nil && t.Kind == "metric-descriptor" {
			return c.readTeardownMetricDescriptor(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "alert-channel" {
			return c.readTeardownAlertChannel(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "alert-policy" {
			return c.readTeardownAlertPolicy(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "transfer-job" {
			return c.readTeardownTransferJob(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "project-policy" {
			return c.readTeardownProjectPolicy(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "objects" {
			return c.readTeardownObjects(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "bucket" {
			return c.readTeardownBucket(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "secret" {
			return c.readTeardownSecret(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "iam-role" {
			return c.readTeardownRole(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "service-account" {
			return c.readTeardownAccount(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-firewall" {
			return c.readTeardownFirewall(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-disk" {
			return c.readTeardownDisk(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-network" {
			return c.readTeardownNetwork(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-subnetwork" {
			return c.readTeardownSubnet(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-router" {
			return c.readTeardownRouter(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-address" {
			return c.readTeardownAddress(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-instance" {
			return c.readTeardownInstance(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-operation" && t.ScopeKind == "" {
			return c.readTeardownGlobalOperation(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-operation" && t.ScopeKind == "region" {
			return c.readTeardownRegionalOperation(ctx, runtime, t)
		}
		if c.googleIdentity != nil && t.Kind == "compute-operation" && t.ScopeKind == "zone" {
			return c.readTeardownZonalOperation(ctx, runtime, t)
		}
		request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
		out, err := c.boundary.runSDKTeardownRead(ctx, request, runtime, t)
		var o teardownObservation
		if err != nil || out.Stderr.String() != "" || decodeProviderJSON(out.Stdout, &o, false) != nil || (o.Exists && len(o.Resource) == 0) {
			return teardownObservation{}, errTeardown
		}
		return o, nil
	}
}

// DeploymentTeardownOptions are the reviewed inputs of one approved teardown.
type DeploymentTeardownOptions struct {
	Approval  control.DeploymentApproval
	Directory control.StateDirectory
	Holder    control.BootstrapHolderV1
	Version   string
	Progress  func(stage string)
}

// DeploymentTeardownResult lists every verified outcome; Released is set only
// after the teardown's own lock release was recorded.
type DeploymentTeardownResult struct {
	Outcomes []TeardownOutcome `json:"outcomes"`
	Released bool              `json:"released"`
}

// TeardownDisposableDeployment deletes one completed disposable deployment
// under its own continuous environment lock. It reopens the original control
// storage from the apply's records, requires the reviewed inventory to equal
// the records exactly, deletes in dependency order and releases the lock only
// after recording its terminal intent. Any failure stops with the lock held.
func (c *ReadClient) TeardownDisposableDeployment(ctx context.Context, o DeploymentTeardownOptions) (result DeploymentTeardownResult, err error) {
	// A long operation reuses recent identity checks (owner decision 2026-10-12).
	c.reuseIdentities()
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || o.Version == "" {
		return result, errTeardown
	}
	progress := func(stage string) {
		if o.Progress != nil {
			o.Progress(stage)
		}
	}
	review, err := o.Approval.ReviewedTeardown()
	if err != nil || !o.Approval.ValidAt(c.clock().UTC()) {
		return result, errTeardown
	}
	inventory, _, err := readTeardownInventory(o.Directory, review.ApplyOperationID)
	left, _ := json.Marshal(inventory)
	right, _ := json.Marshal(review.Resources)
	if err != nil || !bytes.Equal(left, right) {
		return result, errTeardown
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return result, errTeardown
	}
	progress("control storage and environment ownership")
	storage, err := openReleasedDeploymentStorage(c, o.Approval, o.Directory)
	if err != nil {
		return result, err
	}
	owner, err := acquireReleasedDeploymentOwnership(ctx, storage, runtime, o.Holder, o.Version)
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			_ = owner.manager.Stop(context.Background())
		}
	}()
	journal := storage.journal
	ops := teardownOperations{
		now:   func() time.Time { return c.clock().UTC() },
		wait:  waitMonitoring,
		stage: progress,
		read:  c.teardownReader(ctx, runtime),
		remove: func(step string, target teardownTarget) ([]byte, error) {
			if !o.Approval.ValidAt(c.clock().UTC()) || !target.validDelete() {
				return nil, errTeardown
			}
			ownership, err := owner.binding.Observe(ctx)
			if err != nil {
				return nil, errTeardown
			}
			if journal.write(step+"-intent", struct {
				Schema    string
				Target    teardownTarget
				Ownership json.RawMessage
			}{"DeploymentTeardownIntentV1", target, ownership.JSON()}) != nil {
				return nil, errTeardown
			}
			raw, err := c.boundary.deleteTeardownResource(ctx, runtime, target)
			if recordErr := journal.write(step+"-result", struct {
				Response  json.RawMessage
				Succeeded bool
			}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
				return nil, errTeardown
			}
			return raw, nil
		},
		record: journal.write,
	}
	result.Outcomes, err = runTeardown(ctx, ops, review)
	if err != nil {
		return result, err
	}
	progress("closure and lock release")
	outcomes, _ := json.Marshal(result.Outcomes)
	if journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", review.OperationID, backupHash(outcomes), c.clock().UTC()}) != nil {
		return result, errTeardown
	}
	released, releaseErr := owner.manager.Release(ctx)
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		return result, fmt.Errorf("%w: lock release uncertain", errTeardown)
	}
	if journal.write("deployment-terminal-result", struct {
		Schema, OperationID, ReleasedSHA256 string
		Released                            control.ProviderObjectDescriptorV1
		Outcomes                            []TeardownOutcome
		CompletedAt                         time.Time
	}{"DeploymentTeardownCompletionV1", review.OperationID, released.SHA256, released.Descriptor, result.Outcomes, c.clock().UTC()}) != nil {
		return result, errTeardown
	}
	result.Released = true
	return result, nil
}
