// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// importPostReleaseApproval preserves the exact older consent bytes for
// historical inspection. Those approvals could never acquire a V2 lock because
// their plan IDs did not satisfy its protocol. Acquisition still refuses them
// before provider calls; an operator must approve a fresh review. Never silently
// rewrite an approval's identity or digest to repair that mismatch.
func importPostReleaseApproval(expected DeploymentApproval, planID string, raw []byte, legacyPrefix string) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("deployment approval document")
	}
	if bytes.Equal(expected.document, raw) {
		return expected, nil
	}
	if (legacyPrefix != "restore-" && legacyPrefix != "teardown-") || len(expected.record.PlanDocumentSHA256) != 64 || planID != legacyPrefix+expected.record.PlanDocumentSHA256[:16] {
		return fail()
	}
	record := expected.record
	record.PlanID = planID
	record.ApprovalSHA256 = ""
	hash, err := hashJSON(record)
	if err != nil {
		return fail()
	}
	record.ApprovalSHA256 = hash
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(encoded, raw) {
		return fail()
	}
	expected.record = record
	expected.document = encoded
	expected.validatedSHA256 = sha256.Sum256(encoded)
	return expected, nil
}
