// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"time"
)

func (r *ownershipRuntime) validateAdoptionHandle(h BootstrapLockHandleV2, now time.Time) error {
	fail := func() error { return invalidBootstrapRecord("lock adoption identity and lineage") }
	parsed, err := ParseLockRecordV2(h.Bytes)
	if err != nil || h.SHA256 != parsed.RecordSHA256 || !h.Descriptor.ObjectDescriptor().MatchesContent(h.Bytes) {
		return fail()
	}
	encoded, err := json.Marshal(h.Record)
	if err != nil || !bytes.Equal(encoded, h.Bytes) {
		return fail()
	}
	e := r.envelope
	if parsed.State != LockStateHeld || parsed.Project != e.Project || parsed.Environment != e.Environment ||
		parsed.WorkflowID != e.WorkflowID || parsed.OperationID != e.OperationID || parsed.PlanID != e.PlanID ||
		parsed.PlanV1Hash != e.PlanV1Hash || parsed.PlanDocumentSHA256 != e.PlanDocumentSHA256 || parsed.ContractHash != e.ContractHash ||
		parsed.EnvelopeSHA256 != e.EnvelopeSHA256 || parsed.EnvelopeBindingSHA256 != e.EnvelopeBindingSHA256 ||
		parsed.Holder == nil || !equalCanonicalValue(*parsed.Holder, r.owner.Holder) || parsed.AcquisitionID == "" ||
		parsed.AcquiredAt == nil || parsed.HeartbeatAt == nil || parsed.LeaseUntil == nil || parsed.AuthorizationValidUntil == nil {
		return fail()
	}
	if now.IsZero() || now.Before(*parsed.HeartbeatAt) || now.Before(*parsed.AcquiredAt) ||
		parsed.AcquiredAt.Before(e.Approval.ApprovedAt) || parsed.AuthorizationValidUntil.After(e.Approval.ValidUntil) ||
		!now.Before(*parsed.AuthorizationValidUntil) || !now.Before(*parsed.LeaseUntil) {
		return fail()
	}
	return nil
}
