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
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// This fixture is a proposal, not authenticated host evidence. Tests acquire
// actual control ownership; native admission independently validates history.
func rotationPreparationApprovalFixture(t *testing.T) (DeploymentApproval, hostoperation.ApplicationRotationReview) {
	t.Helper()
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	hash := strings.Repeat("1", 64)
	user := func(name, id, state string) hostmongo.ApplicationUserState {
		return hostmongo.ApplicationUserState{User: name, AuthDB: "admin", UserID: strings.Repeat(id, 32), OperationID: "op-bbbbbbbbbbbbbbbb", State: state, DocumentSHA256: hash, ObservedAt: now}
	}
	a, b := user("app-a", "a", "active"), user("app-b", "b", "authorizationLocked")
	r := hostoperation.ApplicationRotationReview{
		Schema: "ApplicationRotationReviewV1", Account: "owner@example.invalid", Environment: "fixture-env", OperationID: "op-aaaaaaaaaaaaaaaa", ApplyOperationID: "op-bbbbbbbbbbbbbbbb", ApplyCompletionSHA256: hash, EnrollmentSHA256: hash,
		Profile: "app", ActiveUser: "app-a", StandbyUser: "app-b", Secret: "projects/fixture-project/secrets/ctrldb-fixture-env-app-app", SecretMetadataSHA256: hash, ProtectionSHA256: hash, CreatedAt: now, ValidUntil: now.Add(20 * time.Minute),
		Observation: hostoperation.ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: hash, ConfigurationSHA256: hash, OriginalReceiptSHA256: hash, ObservedAt: now, ValidUntil: now.Add(30 * time.Second),
			Resources: hostoperation.BootResourceIdentity{Project: "fixture-project", ProjectNumber: "123456789", Zone: "us-central1-a", InstanceName: "fixture-vm", InstanceID: "123", ServiceAccount: "fixture-host@fixture-project.iam.gserviceaccount.com", BootDisk: hostoperation.BootDiskIdentity{Name: "fixture-boot", ID: "456", DeviceName: "boot"}, DataDisk: hostoperation.BootDiskIdentity{Name: "fixture-data", ID: "789", DeviceName: "data"}},
			Pairs:     []hostoperation.ApplicationPairObservation{{Profile: "app", OriginalA: a, OriginalB: b, A: a, B: b}}},
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hashJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := PrepareApplicationRotationPreparationApproval(raw, r.OperationID, r.Account, digest, r.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	return approval, r
}

func TestApplicationRotationPreparationApprovalBindsExactConsentAndDetachesReview(t *testing.T) {
	a, r := rotationPreparationApprovalFixture(t)
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.WorkflowID() != domain.ApplicationRotationWorkflowID || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) || parsed.ValidAt(r.CreatedAt.Add(-time.Second)) {
		t.Fatal("approval lifetime or workflow")
	}
	review, err := parsed.ReviewedApplicationRotationPreparation()
	if err != nil {
		t.Fatal(err)
	}
	review.Observation.Pairs[0].Profile = "changed"
	if _, err := parsed.ReviewedApplicationRotationPreparation(); err != nil {
		t.Fatal("returned review mutated approval", err)
	}
	if _, err := parsed.ReviewedDiskGrowth(); err == nil {
		t.Fatal("rotation preparation authorizes disk growth")
	}
	if _, err := parsed.ReviewedPlan(); err == nil {
		t.Fatal("rotation preparation authorizes provisioning")
	}
	if _, err := parsed.ReviewedRestore(); err == nil {
		t.Fatal("rotation preparation authorizes restore")
	}
	if _, err := parsed.ReviewedTeardown(); err == nil {
		t.Fatal("rotation preparation authorizes teardown")
	}
	if _, err := parsed.ReviewedVMMaintenance(); err == nil {
		t.Fatal("rotation preparation authorizes VM maintenance")
	}
	if _, err := parsed.ReviewedHostInspection(); err == nil {
		t.Fatal("rotation preparation authorizes independent host inspection")
	}
	other, _ := vmMaintenanceApprovalFixture(t)
	if _, err := other.ReviewedApplicationRotationPreparation(); err == nil {
		t.Fatal("maintenance approval authorizes rotation preparation")
	}
	changed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	changed.rotation.Observation.Pairs[0].Profile = "changed"
	if _, err := changed.ReviewedApplicationRotationPreparation(); err == nil {
		t.Fatal("changed private review accepted")
	}
	hash, _ := hashJSON(r)
	for name, args := range map[string][]string{
		"hash":        {r.OperationID, r.Account, strings.Repeat("0", 64), r.Environment},
		"operation":   {"op-ffffffffffffffff", r.Account, hash, r.Environment},
		"account":     {r.OperationID, "other@example.invalid", hash, r.Environment},
		"environment": {r.OperationID, r.Account, hash, "other"},
	} {
		if _, err := PrepareApplicationRotationPreparationApproval(a.PlanJSON(), args[0], args[1], args[2], args[3], r.CreatedAt); err == nil {
			t.Fatal("foreign consent admitted", name)
		}
	}
	for _, at := range []time.Time{r.CreatedAt.Add(-time.Second), r.ValidUntil} {
		if _, err := PrepareApplicationRotationPreparationApproval(a.PlanJSON(), r.OperationID, r.Account, hash, r.Environment, at); err == nil {
			t.Fatal("stale consent admitted")
		}
	}
	for _, field := range []string{"protection", "secret"} {
		draft := r
		if field == "protection" {
			draft.ProtectionSHA256 = strings.Repeat("0", 64)
		} else {
			draft.SecretMetadataSHA256 = strings.Repeat("0", 64)
		}
		raw, err := json.Marshal(draft)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := hashJSON(draft)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PrepareApplicationRotationPreparationApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt); err == nil {
			t.Fatal("unobserved preview hash approved", field)
		}
	}
	for _, fault := range []string{"workflow", "deadline", "cost", "storage", "plan", "steps"} {
		v := a.record
		switch fault {
		case "workflow":
			v.WorkflowID = domain.ProvisioningWorkflowID
		case "deadline":
			v.ValidUntil = v.ValidUntil.Add(time.Second)
		case "cost":
			v.CostReview = []byte(`{}`)
		case "storage":
			v.StorageConsent = &DeploymentStorageConsent{}
		case "plan":
			v.Plan = bytes.Replace(v.Plan, []byte(`"activeUser":"app-a"`), []byte(`"activeUser":"app-b"`), 1)
		case "steps":
			v.StepsSHA256 = strings.Repeat("f", 64)
		}
		raw, _ := json.Marshal(v)
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("tampered approval accepted", fault)
		}
	}
	for _, raw := range [][]byte{append([]byte(" "), a.JSON()...), bytes.Replace(a.JSON(), []byte(`"workflowId":`), []byte(`"unknown":null,"workflowId":`), 1), bytes.Replace(a.JSON(), []byte(`"schema":"DeploymentApprovalV1"`), []byte(`"schema":"DeploymentApprovalV1","schema":"DeploymentApprovalV1"`), 1)} {
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("ambiguous approval accepted")
		}
	}
}

func TestApplicationRotationPreparationStageRequiresLiveMatchingOwner(t *testing.T) {
	for _, lifecycle := range []bool{false, true} {
		name := "preparation"
		if lifecycle {
			name = "lifecycle"
		}
		t.Run(name, func(t *testing.T) { testApplicationRotationStageRequiresLiveMatchingOwner(t, lifecycle) })
	}
}

func testApplicationRotationStageRequiresLiveMatchingOwner(t *testing.T, lifecycle bool) {
	for _, fault := range []string{"none", "wrong scope", "foreign approval", "no owner", "canceled", "expired", "deadline", "lost", "stopped", "expires during work"} {
		t.Run(fault, func(t *testing.T) {
			a, r := rotationPreparationApprovalFixture(t)
			stage := DuringApplicationRotationPreparationStage
			if lifecycle {
				stage = DuringApplicationRotationStage
			}
			if lifecycle != (fault == "wrong scope") {
				a, r = rotationLifecycleApprovalFixture(t)
			}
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
				digest, hashErr := hashJSON(r)
				if marshalErr != nil || hashErr != nil {
					t.Fatal("foreign approval fixture")
				}
				a, err = prepareApplicationRotationApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt, r.Schema)
				if err != nil {
					t.Fatal(err)
				}
			case "no owner":
				owner = nil
			case "canceled":
				cancel()
			case "expired":
				clock.Advance(r.ValidUntil.Sub(clock.Now()))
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
			evidence, err := stage(ctx, owner, a, until, func(context.Context) error {
				called = true
				if fault == "expires during work" {
					clock.Advance(r.ValidUntil.Sub(clock.Now()))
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

func rotationLifecycleApprovalFixture(t *testing.T) (DeploymentApproval, hostoperation.ApplicationRotationReview) {
	t.Helper()
	_, r := rotationPreparationApprovalFixture(t)
	r.Schema = "ApplicationRotationReviewV2"
	r.ValidUntil = r.CreatedAt.Add(2 * time.Hour)
	r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 1800, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 300, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hashJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	a, err := PrepareApplicationRotationApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return a, r
}

func TestApplicationRotationLifecycleConsentCannotWidenPreparation(t *testing.T) {
	prep, _ := rotationPreparationApprovalFixture(t)
	full, r := rotationLifecycleApprovalFixture(t)
	if bytes.Contains(prep.PlanJSON(), []byte(`"lifecycle"`)) {
		t.Fatal("V1 canonical bytes changed")
	}
	if _, err := prep.ReviewedApplicationRotation(); err == nil {
		t.Fatal("preparation authorizes lifecycle")
	}
	if _, err := full.ReviewedApplicationRotationPreparation(); err == nil {
		t.Fatal("full lifecycle passed preparation-only API")
	}
	if _, err := PrepareApplicationRotationApproval(prep.PlanJSON(), prep.record.OperationID, prep.record.Account, prep.record.PlanDocumentSHA256, prep.record.Environment, prep.record.ApprovedAt); err == nil {
		t.Fatal("V1 widened to lifecycle")
	}
	if _, err := PrepareApplicationRotationPreparationApproval(full.PlanJSON(), r.OperationID, r.Account, full.record.PlanDocumentSHA256, r.Environment, r.CreatedAt); err == nil {
		t.Fatal("V2 silently narrowed")
	}
	parsed, err := ParseDeploymentApproval(full.JSON())
	if err != nil {
		t.Fatal(err)
	}
	detached, err := parsed.ReviewedApplicationRotation()
	if err != nil {
		t.Fatal(err)
	}
	detached.Lifecycle.HealthChecks[0].URL = "https://other.example.invalid/health"
	detached.Lifecycle.GraceHours = 0
	again, err := parsed.ReviewedApplicationRotation()
	if err != nil || again.Lifecycle.HealthChecks[0].URL != r.Lifecycle.HealthChecks[0].URL || again.Lifecycle.GraceHours != 24 {
		t.Fatal("review aliases consent", err)
	}
	for _, change := range []string{"policy", "steps", "schema", "lifetime"} {
		record := full.record
		switch change {
		case "policy":
			record.Plan = bytes.Replace(record.Plan, []byte(`"allowIdle":false`), []byte(`"allowIdle":true`), 1)
		case "steps":
			record.StepsSHA256 = prep.record.StepsSHA256
		case "schema":
			record.Plan = bytes.Replace(record.Plan, []byte("ApplicationRotationReviewV2"), []byte("ApplicationRotationReviewV1"), 1)
		case "lifetime":
			record.ValidUntil = record.ValidUntil.Add(time.Second)
		}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("changed lifecycle retained consent", change)
		}
	}

}

func TestApplicationRotationConsentBindsTemporaryAdminCertificates(t *testing.T) {
	approval, _ := rotationLifecycleApprovalFixture(t)
	legacySteps := []string{"verify-original-custody", "refresh-recovery-and-secret-state", "prepare-idle-application-slot", "verify-prepared-credential", "publish-prepared-secret-version", "confirm-manual-consumer-restart", "verify-two-connection-samples-30-seconds-apart", "retire-old-slot-with-reviewed-policy", "disable-old-secret-version-without-destroying", "verify-application-health-and-new-pitr", "record-active-slot-and-update-documentation", "preserve-live-state-derived-rollback"}
	currentSteps := append([]string{legacySteps[0], "issue-temporary-os-admin-login-certificates"}, legacySteps[1:]...)
	want, err := hashJSON(currentSteps)
	if err != nil || approval.record.StepsSHA256 != want || ApplicationRotationCredentialLifetime != 5*time.Minute {
		t.Fatal("certificate access escaped consent", err)
	}
	legacy := approval.record
	legacy.StepsSHA256, err = hashJSON(legacySteps)
	if err != nil {
		t.Fatal(err)
	}
	// Recompute the outer hash too: rejection must concern the old permitted
	// effects, not merely a damaged envelope checksum.
	legacy.ApprovalSHA256 = ""
	legacy.ApprovalSHA256, err = hashJSON(legacy)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDeploymentApproval(raw); err == nil {
		t.Fatal("legacy consent silently gained certificate issuance")
	}
	if _, err := ParseDeploymentApproval(approval.JSON()); err != nil {
		t.Fatal("explicit certificate consent refused", err)
	}
}

func TestApplicationRotationLifecyclePolicyRejectsIncompleteOrUnsupportedConsent(t *testing.T) {
	full, original := rotationLifecycleApprovalFixture(t)
	mutations := map[string]func(*hostoperation.ApplicationRotationReview){
		"missing policy":      func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle = nil },
		"policy on V1":        func(r *hostoperation.ApplicationRotationReview) { r.Schema = "ApplicationRotationReviewV1" },
		"unknown schema":      func(r *hostoperation.ApplicationRotationReview) { r.Schema = "ApplicationRotationReviewV3" },
		"restart command":     func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.RestartMode = "command" },
		"restart endpoint":    func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.RestartMode = "orchestrator" },
		"missing wait":        func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.WaitForRestartSeconds = 0 },
		"short wait":          func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.WaitForRestartSeconds = 29 },
		"long wait":           func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.WaitForRestartSeconds = 3601 },
		"missing retirement":  func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.RetirementMode = "" },
		"destroy":             func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.RetirementMode = "destroy" },
		"missing grace":       func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.GraceHours = 0 },
		"unsupported grace":   func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.GraceHours = 48 },
		"lock now with grace": func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.RetirementMode = "lock-now" },
		"missing health":      func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.HealthChecks = nil },
		"duplicate health": func(r *hostoperation.ApplicationRotationReview) {
			r.Lifecycle.HealthChecks = append(r.Lifecycle.HealthChecks, r.Lifecycle.HealthChecks[0])
		},
		"health no timeout":   func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.HealthTimeoutSeconds = 0 },
		"health long timeout": func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.HealthTimeoutSeconds = 301 },
		"health wrong status": func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.HealthChecks[0].Expect = 302 },
		"health invalid name": func(r *hostoperation.ApplicationRotationReview) { r.Lifecycle.HealthChecks[0].Name = "bad name" },
		"short lifetime":      func(r *hostoperation.ApplicationRotationReview) { r.ValidUntil = r.CreatedAt.Add(time.Hour) },
		"long lifetime": func(r *hostoperation.ApplicationRotationReview) {
			r.ValidUntil = r.CreatedAt.Add(4*time.Hour + time.Nanosecond)
		},
	}
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			r, err := full.ReviewedApplicationRotation()
			if err != nil {
				t.Fatal(err)
			}
			change(&r)
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hostoperation.ParseApplicationRotationReview(raw, original.CreatedAt); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	for _, target := range []string{"http://app.example.invalid/health", "https://user:password@app.example.invalid/health", "https://app.example.invalid/health?token=secret", "https://app.example.invalid/health?", "https://app.example.invalid/health#fragment", "https://app.example.invalid/health#", "https://app.example.invalid/%68ealth", "https:///health", "https://app.example.invalid/health\\bad", "https://app.example.invalid/health bad"} {
		r, err := full.ReviewedApplicationRotation()
		if err != nil {
			t.Fatal(err)
		}
		r.Lifecycle.HealthChecks[0].URL = target
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hostoperation.ParseApplicationRotationReview(raw, r.CreatedAt); err == nil {
			t.Fatal("unsafe health target accepted")
		}
	}
	for _, raw := range [][]byte{
		bytes.Replace(full.PlanJSON(), []byte(`"allowIdle":false,`), nil, 1),
		bytes.Replace(full.PlanJSON(), []byte(`"allowIdle":false`), []byte(`"allowIdle":false,"allowIdle":true`), 1),
		bytes.Replace(full.PlanJSON(), []byte(`"restartMode":"manual"`), []byte(`"restartMode":"manual","unknown":true`), 1),
	} {
		if _, err := hostoperation.ParseApplicationRotationReview(raw, original.CreatedAt); err == nil {
			t.Fatal("noncanonical policy accepted")
		}
	}
	// Immediate retirement and idle consumers each require changed reviewed bytes.
	r, err := full.ReviewedApplicationRotation()
	if err != nil {
		t.Fatal(err)
	}
	r.Lifecycle.RetirementMode = "lock-now"
	r.Lifecycle.GraceHours = 0
	r.Lifecycle.AllowIdle = true
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hashJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareApplicationRotationApproval(raw, r.OperationID, r.Account, full.record.PlanDocumentSHA256, r.Environment, r.CreatedAt); err == nil {
		t.Fatal("changed policy reused earlier review hash")
	}
	immediate, err := PrepareApplicationRotationApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt)
	if err != nil || immediate.record.ApprovalSHA256 == full.record.ApprovalSHA256 {
		t.Fatal("explicit immediate/idle policy", err)
	}
}

func TestApplicationRotationLifecyclePolicyTimeBoundaries(t *testing.T) {
	full, original := rotationLifecycleApprovalFixture(t)
	for _, wait := range []int{30, 3600} {
		for _, health := range []int{1, 300} {
			for _, maximum := range []bool{false, true} {
				r, err := full.ReviewedApplicationRotation()
				if err != nil {
					t.Fatal(err)
				}
				r.Lifecycle.WaitForRestartSeconds = wait
				r.Lifecycle.HealthTimeoutSeconds = health
				duration := time.Duration(2*wait+health)*time.Second + 7*time.Minute
				if maximum {
					duration = 4 * time.Hour
				}
				r.ValidUntil = r.CreatedAt.Add(duration)
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := hostoperation.ParseApplicationRotationReview(raw, original.CreatedAt); err != nil {
					t.Fatal("valid time boundary", err)
				}
				if _, err := hostoperation.ParseApplicationRotationReview(raw, r.ValidUntil); err == nil {
					t.Fatal("expired review accepted")
				}
				if !maximum {
					r.ValidUntil = r.ValidUntil.Add(-time.Nanosecond)
					raw, err = json.Marshal(r)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := hostoperation.ParseApplicationRotationReview(raw, original.CreatedAt); err == nil {
						t.Fatal("insufficient time accepted")
					}
				}
			}
		}
	}
}
