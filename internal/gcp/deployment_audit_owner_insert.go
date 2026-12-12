// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errDeploymentAuditOwnerInsert = errors.New("deployment audit owner write outcome unknown; preserve original response and investigate before retrying")

// A bound conditional request, never execution authority. The production gate
// must still establish original bucket protection, permissions, spending and
// cleanup immediately before dispatch. No overwrite or saved-evidence import.
type sdkDeploymentAuditOwnerInsertTarget struct {
	Approval       control.DeploymentApproval
	Creation       control.DeploymentAuditBucketCreationEvidence
	Bucket, Object string
	Content        []byte
}

func (t sdkDeploymentAuditOwnerInsertTarget) requestJSON(at time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errDeploymentAuditOwnerInsert }
	name, err := t.Creation.ValidateOwnerIntent(t.Approval, t.Content, at)
	if err != nil || name.String() != t.Object || !storageBucketNamePattern.MatchString(t.Bucket) || !accountPattern.MatchString(t.Approval.Scope().Account) || !iamProjectIDPattern.MatchString(t.Approval.Scope().Project) {
		return fail()
	}
	submission, err := auditSubmissionFromCreation(t.Creation.JSON(), t.Approval, at)
	if err != nil || submission.original.Identity.Name != t.Bucket {
		return fail()
	}
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(t.Content).CRC32C)
	return json.Marshal(struct {
		Account            string `json:"account"`
		Project            string `json:"project"`
		Bucket             string `json:"bucket"`
		Object             string `json:"object"`
		ExpectedGeneration uint64 `json:"expectedGeneration"`
		Content            []byte `json:"content"`
		CRC32C             string `json:"crc32c"`
	}{t.Approval.Scope().Account, t.Approval.Scope().Project, t.Bucket, t.Object, 0, bytes.Clone(t.Content), base64.StdEncoding.EncodeToString(checksum[:])})
}

func parseDeploymentAuditOwnerSubmission(raw []byte, t sdkDeploymentAuditOwnerInsertTarget, dispatched, received time.Time) (control.ObjectDescriptor, error) {
	if _, err := t.requestJSON(dispatched); err != nil || !t.Approval.ValidAt(received) {
		return control.ObjectDescriptor{}, errDeploymentAuditOwnerInsert
	}
	descriptor, err := parseDeploymentObjectSubmission(raw, t.Bucket, t.Object, 0, t.Content, dispatched, received)
	if err != nil {
		return control.ObjectDescriptor{}, errDeploymentAuditOwnerInsert
	}
	return descriptor, nil
}
