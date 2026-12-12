// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// DeploymentStorageConsent binds the existing deletion guard and the deliberate
// failure disposition to the same plan/cost approval. It does not create a
// guard, prove its provider state, or approve later retention-lock execution.
// The retained resources are exactly the audit/control targets in the plan.
type DeploymentStorageConsent struct {
	GuardPolicy              []byte `json:"guardPolicy"`
	GuardSHA256              string `json:"guardSha256"`
	RetainBootstrapBuckets   bool   `json:"retainBootstrapBuckets"`
	TrustGuardAdministrators bool   `json:"trustGuardAdministrators"`
}

func (c DeploymentStorageConsent) valid() bool {
	h := sha256.Sum256(c.GuardPolicy)
	return c.RetainBootstrapBuckets && c.TrustGuardAdministrators && len(c.GuardPolicy) > 0 && len(c.GuardPolicy) <= 64<<10 && json.Valid(c.GuardPolicy) && rejectDuplicateKeys(c.GuardPolicy) == nil && hex.EncodeToString(h[:]) == c.GuardSHA256
}

// PrepareDeploymentStorageApproval records explicit consequences. Provider
// admission independently validates the guard schema, identity and effective
// permissions before creating either bucket. Failed creation never triggers
// blind deletion: original resources and records remain for investigation.
func PrepareDeploymentStorageApproval(plan provision.Plan, operation, account, project, planHash string, cost []byte, costHash string, storage DeploymentStorageConsent, at time.Time) (DeploymentApproval, error) {
	if !storage.valid() {
		return DeploymentApproval{}, invalidBootstrapRecord("storage consequence consent required")
	}
	return prepareDeploymentApproval(plan, operation, account, project, planHash, cost, costHash, &storage, at)
}
func (a DeploymentApproval) StorageConsent() (DeploymentStorageConsent, bool) {
	if a.record.StorageConsent == nil {
		return DeploymentStorageConsent{}, false
	}
	c := *a.record.StorageConsent
	c.GuardPolicy = bytes.Clone(c.GuardPolicy)
	return c, c.valid()
}
