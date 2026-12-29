// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"time"
)

// ValidateCompensationPermissionEvidence requires fresh proof of exactly the
// sealed compensation catalogue. Forward grants cannot authorize deletion.
func ValidateCompensationPermissionEvidence(plan CompiledPlan, step string, evidence PermissionEvidence, now time.Time) error {
	if plan.DocumentHash() == "" || !validUTC(now) || now.Before(plan.Plan().CreatedAt) || !now.Before(plan.Plan().ExpiresAt) || evidence.ValidUntil.Sub(evidence.ObservedAt) > observation.MaxEvidenceLifetime {
		return blocked("compensation permission admission")
	}
	for _, intent := range plan.Intents() {
		if intent.StepID != step {
			continue
		}
		if intent.Compensation == "" || len(intent.CompensationPermissions) == 0 {
			return blocked("compensation permission catalogue")
		}
		return validatePermissionEvidence(evidence, []stepDefinition{{forwardPermissions: intent.CompensationPermissions}}, plan.Plan().Principal, plan.Plan().ProjectID, now)
	}
	return blocked("unknown compensation step")
}
