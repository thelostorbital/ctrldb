// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// originalInitialBucket supplies only an incarnation for subsequent reads.
// Historical creation evidence cannot authorize a new write or prove current
// retention, access, or storage usage.
func (s *diskGrowthSource) originalInitialBucket(kind string) (control.BucketDescriptor, error) {
	fail := func() (control.BucketDescriptor, error) {
		return control.BucketDescriptor{}, errDiskGrowthSource
	}
	if s == nil || !s.unchanged() || !iamValidUTC(s.completion.CompletedAt) {
		return fail()
	}
	at := s.approval.ValidUntil().Add(-time.Nanosecond)
	var bucket control.BucketDescriptor
	var number string
	switch kind {
	case "control":
		name := "deployment-storage-admission-" + s.approval.Scope().OperationID + ".creation.json"
		var record deploymentControlCreationRecord
		var verification deploymentControlVerificationRecord
		if !s.read(name, &record) || decodeControlCreationRecord(record.Verification, &verification) != nil || verification.ObservedAt.After(s.completion.CompletedAt) {
			return fail()
		}
		original, err := controlSubmissionFromCreation(s.files[name], s.approval, at)
		if err != nil {
			return fail()
		}
		bucket, number = original.original, original.projectNumber
	case "audit":
		name := "deployment-audit-" + s.approval.Scope().OperationID + ".verified.json"
		var record deploymentAuditCreationRecord
		var verification deploymentAuditVerificationRecord
		if !s.read(name, &record) || decodeAuditCreationRecord(record.Verification, &verification) != nil || verification.ObservedAt.After(s.completion.CompletedAt) {
			return fail()
		}
		original, err := auditSubmissionFromCreation(s.files[name], s.approval, at)
		if err != nil {
			return fail()
		}
		bucket, number = original.original, original.projectNumber
	default:
		return fail()
	}
	if number != s.number || bucket.Identity.Project != s.inputs.Project || !s.unchanged() {
		return fail()
	}
	return bucket, nil
}
