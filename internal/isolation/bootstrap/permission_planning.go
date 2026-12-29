// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

// InitialPermissionCatalogue separates real project-scoped requirements from
// requirements evaluated only once the target exists. It never substitutes a
// parent resource for a child's permission tuple.
func InitialPermissionCatalogue(configuration config.HarnessConfiguration, account string) ([]PermissionGrant, []PermissionRequirement, error) {
	if account == "" || account != strings.TrimSpace(account) {
		return nil, nil, invalidCompile("permission principal")
	}
	desired := desiredStateFor(configuration, account)
	resources, err := buildDesiredResources(desired)
	if err != nil {
		return nil, nil, err
	}
	definitions, err := bindStepPermissionMatrices(planningStepRegistry(resources, PermissionEvidence{Schema: PermissionEvidenceSchemaV3}), resources, account)
	all := expectedPermissionGrants(definitions)
	if err != nil {
		return nil, nil, err
	}
	grants, deferred := splitInitialPermissions(all)
	return grants, deferred, nil
}

func splitInitialPermissions(all []PermissionGrant) ([]PermissionGrant, []PermissionRequirement) {
	grants := make([]PermissionGrant, 0)
	deferred := make([]PermissionRequirement, 0)
	for _, grant := range all {
		if grant.ResourceID == projectPermissionResourceID {
			grants = append(grants, grant)
		} else {
			deferred = append(deferred, grant.PermissionRequirement)
		}
	}
	return grants, deferred
}

// ValidateInitialPermissionEvidence validates planning evidence only. Execution
// and durable step claims continue to require complete V2 positive evidence.
func ValidateInitialPermissionEvidence(configuration config.HarnessConfiguration, account string, evidence PermissionEvidence, now time.Time) error {
	grants, deferred, err := InitialPermissionCatalogue(configuration, account)
	if err != nil {
		return err
	}
	return validateInitialPermissions(evidence, grants, deferred, account, configuration.Project(), now)
}

func validateInitialPermissions(evidence PermissionEvidence, grants []PermissionGrant, deferred []PermissionRequirement, account, project string, now time.Time) error {
	if evidence.Schema != PermissionEvidenceSchemaV3 || evidence.Account != account || evidence.Project != project ||
		!validUTC(now) || !validUTC(evidence.ObservedAt) || !validUTC(evidence.ValidUntil) ||
		now.Before(evidence.ObservedAt) || !now.Before(evidence.ValidUntil) ||
		evidence.ValidUntil.Sub(evidence.ObservedAt) > observation.MaxEvidenceLifetime ||
		len(grants) == 0 || len(deferred) == 0 || !slices.Equal(grants, evidence.Grants) || !slices.Equal(deferred, evidence.Deferred) {
		return blocked("initial permission evidence")
	}
	revision := evidence.Revision
	evidence.Revision = ""
	actual, err := hashJSON(evidence)
	if err != nil || !sha256Pattern.MatchString(revision) || actual != revision {
		return blocked("initial permission revision")
	}
	return nil
}

func validatePlanningPermissionEvidence(evidence PermissionEvidence, definitions []stepDefinition, account, project string, now time.Time) error {
	if evidence.Schema != PermissionEvidenceSchemaV3 {
		return validatePermissionEvidence(evidence, definitions, account, project, now)
	}
	grants, deferred := splitInitialPermissions(expectedPermissionGrants(definitions))
	return validateInitialPermissions(evidence, grants, deferred, account, project, now)
}

func compiledPermissionSchema(evidence PermissionEvidence) string {
	if evidence.Schema == PermissionEvidenceSchemaV3 {
		return CompiledPlanSchemaV7
	}
	return CompiledPlanSchemaV6
}

func planningPermissionGranted(evidence PermissionEvidence, step, permission string) bool {
	for _, pending := range evidence.Deferred {
		if pending.StepID == step && pending.Permission == permission {
			return false
		}
	}
	return true
}

func planningPreconditions(evidence PermissionEvidence) []domain.PlanPrecondition {
	result := planPreconditions()
	if evidence.Schema == PermissionEvidenceSchemaV3 {
		for i := range result {
			if result[i].ID == "permissions-proven" {
				result[i].OK = false
				result[i].Detail = redact.Sanitize("project permissions verified; exact resource permissions remain deferred until their targets exist and must pass before dispatch")
			}
		}
	}
	return result
}

// planningStepRegistry separates control creation from configuration. The
// creation claim proves project permissions; a later claim proves permissions
// on the resulting bucket. Legacy complete plans retain their original graph.
func planningStepRegistry(resources []DesiredResource, evidence PermissionEvidence) []stepDefinition {
	definitions := stepRegistry(resources)
	if evidence.Schema != PermissionEvidenceSchemaV3 {
		return definitions
	}
	result := make([]stepDefinition, 0, len(definitions)+1)
	for _, definition := range definitions {
		definition.storageObjectPolicyLookup = true
		// Replacing object bytes (including generation-CAS lock renewal) uses
		// objects.insert: create plus delete, not metadata update permission.
		switch definition.kind {
		case IntentLockAdoption, IntentAuditRetention, IntentBucketIAM, IntentLockContinuity, IntentLockRelease:
			if slices.Contains(definition.permissions, "storage.objects.update") {
				permissions := make([]string, 0, len(definition.permissions)+1)
				for _, permission := range definition.permissions {
					if permission != "storage.objects.update" {
						permissions = append(permissions, permission)
					}
				}
				if !slices.Contains(permissions, "storage.objects.create") {
					permissions = append(permissions, "storage.objects.create")
				}
				permissions = append(permissions, "storage.objects.delete")
				definition.permissions = permissions
			}
		}
		if definition.id == "k2-control-bucket" {
			creation := definition
			creation.id = "k2c-control-create"
			creation.permissions = []string{"storage.buckets.create", "storage.buckets.list"}
			creation.verification = []string{"original insert identity is recorded and independently verified"}
			creation.summary = "create the control bucket and record its original incarnation"
			creation.success = "the created bucket incarnation is durably attributable"
			result = append(result, creation)
			definition.dependencies = []string{creation.id}
			definition.permissions = []string{"storage.buckets.list", "storage.buckets.get", "storage.buckets.update", "storage.objects.create", "storage.objects.get"}
			definition.summary = "configure and verify the previously created control bucket"
		}
		// Record I/O revalidates the original bucket through a project-scoped
		// bucket list before and after each request.
		switch definition.kind {
		case IntentAuditBootstrap, IntentBootstrapOwner, IntentBootstrapLock, IntentLockAdoption,
			IntentAuditRetention, IntentSeedControl, IntentLockContinuity, IntentLockRelease:
			if !slices.Contains(definition.permissions, "storage.buckets.list") {
				definition.permissions = append(append([]string(nil), definition.permissions...), "storage.buckets.list")
			}
		}
		result = append(result, definition)
	}
	return result
}
