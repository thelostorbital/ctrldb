// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func hostInspectionApprovalFixture(t *testing.T) (DeploymentApproval, provision.HostInspectionReview) {
	t.Helper()
	_, v := vmMaintenanceApprovalFixture(t)
	var plan struct {
		Manifest struct {
			Spec struct {
				Host struct {
					ServiceAccount string `json:"serviceAccount"`
				} `json:"host"`
			} `json:"spec"`
		} `json:"manifest"`
	}
	if json.Unmarshal(v.ApplyPlan, &plan) != nil {
		t.Fatal("manifest")
	}
	r := provision.HostInspectionReview{Schema: "HostInspectionReviewV1", Purpose: "vm-maintenance-preview", AccessLevel: "os-admin-login", Account: v.Account, Project: v.Project, ProjectNumber: v.ProjectNumber, Environment: v.Environment, OperationID: v.OperationID, ApplyOperationID: v.ApplyOperationID, ApplyApprovalSHA256: v.ApplyApprovalSHA256, ApplyApprovedAt: v.ApplyApprovedAt, ApplyPlan: v.ApplyPlan, SourceSHA256: strings.Repeat("a", 64), EnrollmentSHA256: v.EnrollmentSHA256, SessionKeySHA256: strings.Repeat("b", 64), Zone: v.Zone, Instance: v.Instance, ServiceAccount: plan.Manifest.Spec.Host.ServiceAccount, CredentialLifetimeSeconds: 300, CertificateIssuanceAcknowledged: true, CreatedAt: v.CreatedAt, ValidUntil: v.ValidUntil}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := r.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := PrepareHostInspectionApproval(raw, r.OperationID, r.Account, hash, r.Environment, r.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return a, r
}

func TestHostInspectionApprovalBindsConsentWithoutMaintenanceAuthority(t *testing.T) {
	a, r := hostInspectionApprovalFixture(t)
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.WorkflowID() != domain.HostInspectionWorkflowID || !domain.DeploymentWorkflowID(parsed.WorkflowID()) || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) {
		t.Fatal("workflow/lifetime")
	}
	reviewed, err := parsed.ReviewedHostInspection()
	if err != nil {
		t.Fatal(err)
	}
	reviewed.ApplyPlan[0] = '!'
	if _, err := parsed.ReviewedHostInspection(); err != nil {
		t.Fatal("aliased review", err)
	}
	if _, err := parsed.ReviewedVMMaintenance(); err == nil {
		t.Fatal("inspection permits VM maintenance")
	}
	if _, err := parsed.ReviewedPlan(); err == nil {
		t.Fatal("inspection permits provisioning")
	}
	if _, err := parsed.ReviewedRestore(); err == nil {
		t.Fatal("inspection permits restore")
	}
	if _, err := parsed.ReviewedTeardown(); err == nil {
		t.Fatal("inspection permits deletion")
	}
	if _, err := parsed.ReviewedDiskGrowth(); err == nil {
		t.Fatal("inspection permits growth")
	}
	vm, _ := vmMaintenanceApprovalFixture(t)
	if _, err := vm.ReviewedHostInspection(); err == nil {
		t.Fatal("maintenance consent misused for inspection")
	}
	hash, _ := r.SHA256()
	for name, args := range map[string][]string{"operation": {"op-ffffffffffffffff", r.Account, hash, r.Environment}, "account": {r.OperationID, "other@example.invalid", hash, r.Environment}, "hash": {r.OperationID, r.Account, strings.Repeat("0", 64), r.Environment}, "environment": {r.OperationID, r.Account, hash, "other"}} {
		if _, err := PrepareHostInspectionApproval(a.PlanJSON(), args[0], args[1], args[2], args[3], r.CreatedAt); err == nil {
			t.Fatal("foreign consent", name)
		}
	}
	for _, at := range []time.Time{r.CreatedAt.Add(-time.Second), r.ValidUntil} {
		if _, err := PrepareHostInspectionApproval(a.PlanJSON(), r.OperationID, r.Account, hash, r.Environment, at); err == nil {
			t.Fatal("stale consent")
		}
	}
	for _, raw := range [][]byte{append([]byte(" "), a.JSON()...), bytes.Replace(a.JSON(), []byte(`"workflowId":`), []byte(`"unknown":null,"workflowId":`), 1), bytes.Replace(a.JSON(), []byte(`"schema":"DeploymentApprovalV1"`), []byte(`"schema":"DeploymentApprovalV1","schema":"DeploymentApprovalV1"`), 1)} {
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("ambiguous consent")
		}
	}
	for _, fault := range []string{"scope", "plan", "deadline", "workflow", "cost", "storage"} {
		broken := a.record
		switch fault {
		case "scope":
			broken.Account = "other@example.invalid"
		case "plan":
			broken.Plan = []byte(`{}`)
		case "deadline":
			broken.ValidUntil = broken.ValidUntil.Add(time.Second)
		case "workflow":
			broken.WorkflowID = domain.VMMaintenanceWorkflowID
		case "cost":
			broken.CostReview = []byte(`{}`)
		case "storage":
			broken.StorageConsent = &DeploymentStorageConsent{}
		}
		raw, err := json.Marshal(broken)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("changed approval accepted", fault)
		}
	}
}

func TestHostInspectionStageRequiresLiveMatchingOwner(t *testing.T) {
	for _, fault := range []string{"none", "foreign approval", "no owner", "canceled", "expired", "deadline", "lost", "stopped", "expires during work"} {
		t.Run(fault, func(t *testing.T) {
			a, r := hostInspectionApprovalFixture(t)
			clock := &coordinatorClock{now: r.CreatedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), r.Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := fixtureHolderV2()
			holder.Account = r.Account
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t), Store: store, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}, clock.Now, ticker)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			owner, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until := clock.Now().Add(30 * time.Second)
			switch fault {
			case "foreign approval":
				r.OperationID = "op-ffffffffffffffff"
				raw, marshalErr := json.Marshal(r)
				digest, hashErr := r.SHA256()
				if marshalErr != nil || hashErr != nil {
					t.Fatal("foreign approval fixture")
				}
				a, err = PrepareHostInspectionApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "no owner":
				owner = nil
			case "canceled":
				cancel()
			case "expired":
				clock.Advance(provision.HostInspectionReviewValidity)
			case "deadline":
				until = a.ValidUntil().Add(time.Second)
			case "lost":
				owner.mu.Lock()
				owner.lost = true
				owner.mu.Unlock()
			case "stopped":
				stopDeploymentManager(t, manager)
			}
			called := false
			evidence, err := DuringHostInspectionStage(ctx, owner, a, until, func(context.Context) error {
				called = true
				if fault == "expires during work" {
					clock.Advance(provision.HostInspectionReviewValidity)
				}
				return nil
			})
			if fault == "none" {
				if err != nil || !called || !evidence.FreshAt(clock.Now()) {
					t.Fatal("valid owner refused", err)
				}
				return
			}
			if err == nil || evidence.SHA256() != "" || (fault != "expires during work" && called) {
				t.Fatal("unsafe work admitted", err, called)
			}
		})
	}
}
