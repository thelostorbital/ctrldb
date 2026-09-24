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
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errDeploymentPolicyInsert = errors.New("deployment policy write outcome unknown; preserve original response and investigate before retrying")

// No overwrite/generation argument exists for initial seeds. The content must
// exactly match the reviewed production actor, policy, ceiling and plan ID.
// Neither this target nor its saved JSON is execution/admission authority.
type sdkDeploymentPolicyInsertTarget struct {
	Approval           control.DeploymentApproval
	EstimatedRunMicros int64
	Bucket, Object     string
	Content            []byte
}

func (t sdkDeploymentPolicyInsertTarget) requestJSON(at time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errDeploymentPolicyInsert }
	seeds, err := control.DeploymentPolicySeedObjects(t.Approval, t.EstimatedRunMicros, at)
	if err != nil || !storageBucketNamePattern.MatchString(t.Bucket) || !accountPattern.MatchString(t.Approval.Scope().Account) || !iamProjectIDPattern.MatchString(t.Approval.Scope().Project) {
		return fail()
	}
	plan, err := provision.Parse(t.Approval.PlanJSON())
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(at)
	if err != nil || creation.Project != t.Approval.Scope().Project {
		return fail()
	}
	var body struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(creation.Body, &body) != nil || body.Name != t.Bucket {
		return fail()
	}
	matched := false
	for _, seed := range seeds {
		if seed.Name.String() == t.Object && bytes.Equal(seed.Content, t.Content) {
			matched = true
		}
	}
	if !matched {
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

func parseDeploymentPolicySubmission(raw []byte, t sdkDeploymentPolicyInsertTarget, dispatched, received time.Time) (control.ObjectDescriptor, error) {
	if _, err := t.requestJSON(dispatched); err != nil || !t.Approval.ValidAt(received) {
		return control.ObjectDescriptor{}, errDeploymentPolicyInsert
	}
	descriptor, err := parseDeploymentObjectSubmission(raw, t.Bucket, t.Object, 0, t.Content, dispatched, received)
	if err != nil {
		return control.ObjectDescriptor{}, errDeploymentPolicyInsert
	}
	return descriptor, nil
}
