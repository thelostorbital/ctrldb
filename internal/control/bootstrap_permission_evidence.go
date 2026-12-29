// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func cloneClaimPermissionEvidence(value *bootstrap.PermissionEvidence) *bootstrap.PermissionEvidence {
	if value == nil {
		return nil
	}
	cloned := *value
	cloned.Grants = append([]bootstrap.PermissionGrant(nil), value.Grants...)
	return &cloned
}

// The standalone reader verifies structure and integrity. Store admission,
// reconstruction, and provider dispatch additionally compare every tuple with
// the sealed plan. Legacy claims omit this field and retain their original
// short evidence deadline; its presence alone never extends authorization.
func validateClaimPermissionEvidence(claim BootstrapPhaseClaimV1) error {
	if claim.PermissionEvidence == nil {
		return nil
	}
	evidence := *claim.PermissionEvidence
	if evidence.Schema != bootstrap.PermissionEvidenceSchemaV2 || len(evidence.Deferred) != 0 || evidence.Account != claim.Approval.ApprovedBy || evidence.Project != claim.Project ||
		!validUTC(evidence.ObservedAt) || !validUTC(evidence.ValidUntil) || evidence.ObservedAt.Before(claim.ObservedAt) ||
		claim.ClaimedAt.Before(evidence.ObservedAt) || !claim.ClaimedAt.Before(evidence.ValidUntil) ||
		evidence.ValidUntil.Sub(evidence.ObservedAt) > observation.MaxEvidenceLifetime ||
		len(evidence.Grants) == 0 || len(evidence.Grants) > 256 || !sha256Pattern.MatchString(evidence.Revision) {
		return invalidBootstrapRecord("claim permission evidence")
	}
	seen := make(map[bootstrap.PermissionRequirement]bool, len(evidence.Grants))
	for _, grant := range evidence.Grants {
		if !grant.Granted || grant.StepID != claim.StepID || grant.Identity != claim.ExecutingIdentity || grant.Principal != evidence.Account ||
			grant.Permission == "" || grant.ResourceID == "" || grant.ResourceName == "" || grant.ResourceType == "" ||
			!strings.HasSuffix(grant.ResourceService, ".googleapis.com") ||
			!bootstrap.PermissionResourceContextMatches(grant.PermissionRequirement) || seen[grant.PermissionRequirement] {
			return invalidBootstrapRecord("claim permission tuple")
		}
		seen[grant.PermissionRequirement] = true
	}
	revision := evidence.Revision
	evidence.Revision = ""
	hash, err := hashCanonicalJSON(evidence)
	if err != nil || hash != revision {
		return invalidBootstrapRecord("claim permission revision")
	}
	return nil
}

// EvidenceValidUntil is the shortest observation/permission window carried by
// a claim. Approval and plan limits remain additional independent deadlines.
func (claim BootstrapPhaseClaimV1) EvidenceValidUntil() time.Time {
	until := claim.ObservationValidUntil
	if claim.PermissionEvidence != nil && claim.PermissionEvidence.ValidUntil.Before(until) {
		until = claim.PermissionEvidence.ValidUntil
	}
	return until
}
