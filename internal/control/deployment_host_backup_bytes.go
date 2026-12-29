// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// RecordPITRBytes runs on the controller's sole protocol writer after the
// independent provider download. It performs no provider I/O. The original
// authenticated host reports, local file identities and live ownership must
// still match. This receipt is not complete backup protection or lock release.
func (a *deploymentHostAdmission) RecordPITRBytes(ctx context.Context, input hostoperation.PITRVerificationInput, receipt hostoperation.PITRByteVerification) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost || a.backupBytesRecorded || !a.recorded || a.protectionCompleted != len(hostoperation.ProtectionKinds()) || a.protection != nil || a.refresh != nil || ctx == nil || ctx.Err() != nil || !a.milestoneCurrent() || a.checkRecords() != nil {
		return a.fail()
	}
	expected, ok := a.backupState.PITRVerificationInput()
	if !ok || expected != input || !receipt.Matches(input, a.clock().UTC()) {
		return a.fail()
	}
	var m struct {
		Spec struct {
			PBM struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(a.input.Configuration().Manifest().JSON(), &m) != nil || receipt.Bucket != m.Spec.PBM.Bucket || receipt.Object != m.Spec.PBM.Prefix+"/"+input.Bridge.File {
		return a.fail()
	}
	a.owner.mu.Lock()
	ownership := a.owner.last
	lost := a.owner.lost
	a.owner.mu.Unlock()
	if lost || !ownership.FreshAt(a.clock().UTC()) {
		return a.fail()
	}
	a.backupBytesRecorded = true // Consume before the durable write; never retry ambiguity.
	record := struct {
		Schema      string                              `json:"schema"`
		ClaimSHA256 string                              `json:"claimSHA256"`
		Input       hostoperation.PITRVerificationInput `json:"input"`
		Receipt     hostoperation.PITRByteVerification  `json:"receipt"`
		Ownership   json.RawMessage                     `json:"ownership"`
	}{"DeploymentHostPITRBytesV1", a.claim, input, receipt, ownership.JSON()}
	if a.write("backup.pitr.bytes", record) != nil || ctx.Err() != nil || !a.milestoneCurrent() || !receipt.Matches(input, a.clock().UTC()) {
		return a.fail()
	}
	return nil
}

var _ hostoperation.PITRByteRecorder = (*deploymentHostAdmission)(nil)
