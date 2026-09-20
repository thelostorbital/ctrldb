// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// Preserve only accounts with authoritative creation evidence from this exact
// claim. A matching post-failure lookup is not evidence of ownership.
func lifecycleFailedIAMResults(claim control.VerifiedPhaseClaim, record IAMIdentitiesRecord) ([]control.BootstrapResultResourceV1, error) {
	if record.Revision == "" && len(record.CreatedServiceAccounts) == 0 {
		return nil, nil // Authorization may have failed before any call.
	}
	revision := record.Revision
	record.Revision = ""
	hash, err := iamHashCanonical(record)
	if err != nil || revision != hash || record.Project != claim.Record.Project ||
		record.PlanDocumentSHA256 != claim.Record.PlanDocumentSHA256 || record.PlanV1Hash != claim.Record.PlanV1Hash ||
		record.EnvelopeBindingSHA256 != claim.Record.EnvelopeBindingSHA256 || record.OperationID != claim.Record.OperationID ||
		record.StepID != claim.Record.StepID || record.Attempt != claim.Record.Attempt ||
		record.ClaimGeneration != claim.Ref.Descriptor.Generation || claim.Record.Phase != bootstrap.IntentIdentities {
		return nil, lifecycleError("IAM creation evidence lineage")
	}
	created := make(map[string]string, len(record.CreatedServiceAccounts))
	for _, email := range record.CreatedServiceAccounts {
		if _, duplicate := created[email]; duplicate {
			return nil, lifecycleError("duplicate IAM creation evidence")
		}
		uid := ""
		for _, account := range record.ServiceAccounts {
			if account.Email != email {
				continue
			}
			if uid != "" || account.ProjectID != record.Project ||
				account.Name != "projects/"+record.Project+"/serviceAccounts/"+email || !iamUniqueIDPattern.MatchString(account.UniqueID) {
				return nil, lifecycleError("IAM creation identity")
			}
			uid = account.UniqueID
		}
		if uid == "" {
			return nil, lifecycleError("missing IAM creation identity")
		}
		created[email] = uid
	}
	resources := make([]control.BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		resources[index] = control.BootstrapResultResourceV1{ResourceID: expected.ResourceID, ProviderID: expected.ProviderID,
			ObservedStateFingerprint: expected.DesiredStateFingerprint, Outcome: control.ResultUnknown}
		if expected.Kind != bootstrap.ResourceServiceAccount {
			continue
		}
		if uid, exists := created[expected.Name]; exists {
			if expected.Project != record.Project || expected.ProviderID != "projects/"+record.Project+"/serviceAccounts/"+expected.Name {
				return nil, lifecycleError("IAM creation resource binding")
			}
			resources[index].ServiceAccountCreation = &control.BootstrapServiceAccountCreationV1{UniqueID: uid}
			delete(created, expected.Name)
		}
	}
	if len(created) != 0 {
		return nil, lifecycleError("unclaimed IAM creation")
	}
	return resources, nil
}
