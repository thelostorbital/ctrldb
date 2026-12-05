// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func initialCompileRequest(t *testing.T) CompileRequest {
	t.Helper()
	request := validCompileRequest(t)
	grants, deferred, err := InitialPermissionCatalogue(request.Configuration, request.Preflight.Account())
	if err != nil {
		t.Fatal(err)
	}
	request.Permissions.Schema = PermissionEvidenceSchemaV3
	request.Permissions.Grants, request.Permissions.Deferred = grants, deferred
	refreshPermissionRevision(t, &request.Permissions)
	return request
}

func TestInitialPermissionPlanPreservesUnverifiedRequirements(t *testing.T) {
	request := initialCompileRequest(t)
	plan := mustCompile(t, request)
	encoded, err := plan.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(CompiledPlanSchemaV7)) {
		t.Fatal("staged plan not versioned")
	}
	parsed, err := ParseCompiledPlan(encoded)
	if err != nil || parsed.DocumentHash() != plan.DocumentHash() {
		t.Fatalf("roundtrip: %v", err)
	}
	if _, err := ParseCompiledPlan(bytes.Replace(encoded, []byte(CompiledPlanSchemaV7), []byte(CompiledPlanSchemaV6), 1)); err == nil {
		t.Fatal("staged semantics smuggled into old schema")
	}
	pending := 0
	for _, permission := range plan.Plan().Permissions {
		if !permission.Granted {
			pending++
		}
	}
	if pending == 0 {
		t.Fatal("unverified permissions marked granted")
	}
	for _, condition := range plan.Plan().Preconditions {
		if condition.ID == "permissions-proven" && condition.OK {
			t.Fatal("incomplete proof marked complete")
		}
	}
	if err := ValidateStepPermissionEvidence(plan, "k1a-audit-handoff", request.Permissions, request.CreatedAt); err == nil {
		t.Fatal("planning evidence authorized dispatch")
	}
	evidence := plan.PermissionEvidence()
	evidence.Deferred[0].Permission = "tampered"
	if plan.PermissionEvidence().Deferred[0].Permission == "tampered" {
		t.Fatal("deferred evidence aliases plan")
	}
}

func TestInitialPermissionPlanRejectsForgedOrIncompletePartitions(t *testing.T) {
	for _, fault := range []string{"missing project", "denied", "missing deferred", "duplicate deferred", "invented grant", "wrong target", "old schema", "expired", "reordered"} {
		t.Run(fault, func(t *testing.T) {
			request := initialCompileRequest(t)
			proof := &request.Permissions
			switch fault {
			case "missing project":
				proof.Grants = proof.Grants[1:]
			case "denied":
				proof.Grants[0].Granted = false
			case "missing deferred":
				proof.Deferred = proof.Deferred[1:]
			case "duplicate deferred":
				proof.Deferred = append(proof.Deferred, proof.Deferred[0])
			case "invented grant":
				proof.Grants = append(proof.Grants, PermissionGrant{PermissionRequirement: proof.Deferred[0], Granted: true})
				proof.Deferred = proof.Deferred[1:]
			case "wrong target":
				proof.Deferred[0].ResourceName += "-foreign"
			case "old schema":
				proof.Schema = PermissionEvidenceSchemaV2
			case "expired":
				proof.ValidUntil = request.CreatedAt
			case "reordered":
				proof.Deferred[0], proof.Deferred[1] = proof.Deferred[1], proof.Deferred[0]
			}
			refreshPermissionRevision(t, proof)
			if _, err := Compile(request); err == nil {
				t.Fatal("invalid staged evidence accepted")
			}
		})
	}
}

func TestStagedClaimRequiresFreshCompleteStepProof(t *testing.T) {
	request := initialCompileRequest(t)
	plan := mustCompile(t, request)
	step := "k1a-audit-handoff"
	if err := ValidateClaimPermissionEvidence(plan, step, nil, request.CreatedAt); err == nil {
		t.Fatal("staged claim omitted proof")
	}
	if err := ValidateClaimPermissionEvidence(plan, step, &request.Permissions, request.CreatedAt); err == nil {
		t.Fatal("staged evidence passed as full proof")
	}
	legacy := mustCompile(t, validCompileRequest(t))
	if err := ValidateClaimPermissionEvidence(legacy, step, nil, request.CreatedAt); err != nil {
		t.Fatal("legacy claim compatibility lost")
	}
	proof := legacy.PermissionEvidence()
	proof.Grants = nil
	for _, intent := range plan.Intents() {
		if intent.StepID == step {
			for _, requirement := range intent.ForwardPermissions {
				proof.Grants = append(proof.Grants, PermissionGrant{PermissionRequirement: requirement, Granted: true})
			}
		}
	}
	refreshPermissionRevision(t, &proof)
	if err := ValidateClaimPermissionEvidence(plan, step, &proof, request.CreatedAt); err != nil {
		t.Fatal(err)
	}
}

func TestStagedEvidenceRenewalNeverRenewsApproval(t *testing.T) {
	request := initialCompileRequest(t)
	plan := mustCompile(t, request)
	at := request.CreatedAt.Add(10 * time.Minute)
	step := "t1-network"
	proof := PermissionEvidence{Schema: PermissionEvidenceSchemaV2, Account: request.Preflight.Account(), Project: request.Configuration.Project(), ObservedAt: at, ValidUntil: at.Add(3 * time.Minute)}
	for _, intent := range plan.Intents() {
		if intent.StepID == step {
			for _, r := range intent.ForwardPermissions {
				proof.Grants = append(proof.Grants, PermissionGrant{PermissionRequirement: r, Granted: true})
			}
		}
	}
	refreshPermissionRevision(t, &proof)
	deadline, err := ClaimEvidenceDeadline(plan, step, &proof, at, at.Add(2*time.Minute), plan.Plan().ExpiresAt, at)
	if err != nil || deadline != at.Add(2*time.Minute) {
		t.Fatalf("fresh renewal: %v %v", deadline, err)
	}
	for _, fault := range []string{"expired approval", "expired observation", "overlong observation", "proof before observation", "clock regression", "missing proof", "expired proof", "plan expired"} {
		t.Run(fault, func(t *testing.T) {
			observed, until, approval, claimed := at, at.Add(2*time.Minute), plan.Plan().ExpiresAt, at
			candidate := proof
			pointer := &candidate
			switch fault {
			case "expired approval":
				approval = at
			case "expired observation":
				until = at
			case "overlong observation":
				until = at.Add(observation.MaxEvidenceLifetime + time.Minute)
			case "proof before observation":
				observed = at.Add(time.Second)
				claimed = observed
			case "clock regression":
				claimed = at.Add(-time.Second)
			case "missing proof":
				pointer = nil
			case "expired proof":
				candidate.ValidUntil = at
			case "plan expired":
				observed = plan.Plan().ExpiresAt
				until = observed.Add(time.Minute)
				approval = until
				claimed = observed
				candidate.ObservedAt = observed
				candidate.ValidUntil = until
			}
			refreshPermissionRevision(t, &candidate)
			if _, err := ClaimEvidenceDeadline(plan, step, pointer, observed, until, approval, claimed); err == nil {
				t.Fatal("invalid renewal admitted")
			}
		})
	}
	legacy := mustCompile(t, validCompileRequest(t))
	if _, err := ClaimEvidenceDeadline(legacy, step, &proof, at, at.Add(time.Minute), legacy.Plan().ExpiresAt, at); err == nil {
		t.Fatal("legacy deadline silently extended")
	}
}

func TestStagedControlCreationUsesOnlyProjectPermissions(t *testing.T) {
	plan := mustCompile(t, initialCompileRequest(t))
	found := 0
	for _, intent := range plan.Intents() {
		switch intent.StepID {
		case "k2c-control-create":
			found++
			if len(intent.ForwardPermissions) != 2 {
				t.Fatal("unexpected creation catalogue")
			}
			for _, requirement := range intent.ForwardPermissions {
				if requirement.ResourceID != projectPermissionResourceID {
					t.Fatal("creation requires absent child")
				}
			}
		case "k2-control-bucket":
			found++
			for _, requirement := range intent.ForwardPermissions {
				if requirement.Permission == "storage.buckets.create" {
					t.Fatal("configuration can create a replacement")
				}
				if requirement.Permission == "storage.buckets.update" && requirement.ResourceID != "control-bucket" {
					t.Fatal("child permission widened")
				}
			}
		}
	}
	if found != 2 {
		t.Fatal("missing creation/configuration split")
	}
	legacy := mustCompile(t, validCompileRequest(t))
	for _, intent := range legacy.Intents() {
		if intent.StepID == "k2c-control-create" {
			t.Fatal("legacy graph changed")
		}
	}
}

func TestStagedRecordStepsProveProjectBucketObservation(t *testing.T) {
	request := initialCompileRequest(t)
	steps := []string{"k1a-audit-handoff", "bootstrap-owner-election", "k2l-bootstrap-lock", "k2h-lock-adoption", "k1b-audit-retention-lock", "k4-seed-control", "k5-lock-continuity", "terminal-lock-release"}
	for _, step := range steps {
		found := false
		for _, grant := range request.Permissions.Grants {
			if grant.StepID == step && grant.Permission == "storage.buckets.list" {
				if grant.ResourceID != projectPermissionResourceID {
					t.Fatal("bucket observation scoped to a child")
				}
				found = true
			}
		}
		if !found {
			t.Fatalf("%s lacks original-bucket observation permission", step)
		}
	}
}

func TestStagedObjectPermissionKeepsExactConditionContext(t *testing.T) {
	plan := mustCompile(t, initialCompileRequest(t))
	count := 0
	for _, intent := range plan.Intents() {
		for _, requirement := range intent.ForwardPermissions {
			if requirement.ResourceType != "storage.googleapis.com/Object" {
				continue
			}
			parent, object, found := strings.Cut(requirement.ResourceName, "/objects/")
			if !found || object == "" || requirement.FullResourceName != "//storage.googleapis.com/"+parent || requirement.ResourceService != "storage.googleapis.com" {
				t.Fatal("object condition context was lost", requirement)
			}
			count++
		}
	}
	if count == 0 {
		t.Fatal("object permission requirements missing")
	}
	encoded, err := plan.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCompiledPlan(encoded)
	if err != nil || parsed.DocumentHash() != plan.DocumentHash() {
		t.Fatal("new permission plan roundtrip failed", err)
	}
	legacy := mustCompile(t, validCompileRequest(t))
	for _, intent := range legacy.Intents() {
		for _, requirement := range intent.ForwardPermissions {
			if requirement.FullResourceName != "//"+requirement.ResourceService+"/"+requirement.ResourceName {
				t.Fatal("legacy permission semantics changed")
			}
		}
	}
}

func TestStagedLockCASRequiresInsertPermissionsOnExactLock(t *testing.T) {
	plan := mustCompile(t, initialCompileRequest(t))
	for _, step := range []string{"k2h-lock-adoption", "k1b-audit-retention-lock", "k3-bucket-iam", "k5-lock-continuity", "terminal-lock-release"} {
		permissions := map[string]bool{}
		for _, intent := range plan.Intents() {
			if intent.StepID == step {
				for _, r := range intent.ForwardPermissions {
					if r.Permission == "storage.objects.update" {
						t.Fatal("metadata permission used for object replacement")
					}
					if r.ResourceID == "environment-lock" {
						permissions[r.Permission] = true
					}
					if r.Permission == "storage.objects.delete" && r.ResourceID != "environment-lock" && (step != "k2h-lock-adoption" || r.ResourceID != "pending-harness") {
						t.Fatal("replacement permission broadened beyond lock/pending-state records")
					}
				}
			}
		}
		if !permissions["storage.objects.create"] || !permissions["storage.objects.delete"] || !permissions["storage.objects.get"] {
			t.Fatal("missing generation-CAS permissions", step)
		}
	}
}
