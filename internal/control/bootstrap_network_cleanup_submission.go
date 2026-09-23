// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// NetworkCleanupSubmission preserves the direct numeric-ID DELETE response's
// identity immediately after dispatch. Empty operation fields mean the
// transport outcome is unknown; they never authorize retry or cleanup release.
type NetworkCleanupSubmission struct {
	OperationID        string     `json:"operationId,omitempty"`
	OperationName      string     `json:"operationName,omitempty"`
	OperationStatus    string     `json:"operationStatus,omitempty"`
	InsertTime         *time.Time `json:"insertTime,omitempty"`
	EndTime            *time.Time `json:"endTime,omitempty"`
	ResponseSHA256     string     `json:"responseSha256,omitempty"`
	TransportSucceeded bool       `json:"transportSucceeded"`
	DispatchedAt       time.Time  `json:"dispatchedAt"`
	ReceivedAt         time.Time  `json:"receivedAt"`
}

// BootstrapNetworkCleanupSubmissionV1 is a create-only record between the
// provider dispatch and any operation polling. It binds the immutable cleanup
// intent's UUID and numeric incarnation to the original returned operation.
type BootstrapNetworkCleanupSubmissionV1 struct {
	Schema        string                   `json:"schema"`
	Claim         RecordRefV1              `json:"claim"`
	IncarnationID string                   `json:"incarnationId"`
	RequestID     string                   `json:"requestId"`
	Submission    NetworkCleanupSubmission `json:"submission"`
	RecordedAt    time.Time                `json:"recordedAt"`
	RecordSHA256  string                   `json:"recordSha256"`
}

func (value *BootstrapNetworkCleanupSubmissionV1) maximumBytes() int   { return 16384 }
func (value *BootstrapNetworkCleanupSubmissionV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapNetworkCleanupSubmissionV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapNetworkCleanupSubmissionV1) validateCore() error {
	if value.Schema != networkCleanupSchema+"/submission" || !validDescriptor(value.Claim.Descriptor) ||
		!validListedAuditName(value.Claim.Name) || !sha256Pattern.MatchString(value.Claim.RecordSHA256) ||
		!validComputeIncarnation(value.IncarnationID) || !cleanupRequestIDPattern.MatchString(value.RequestID) ||
		!validUTC(value.RecordedAt) || value.RecordedAt.Before(value.Claim.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("cleanup submission")
	}
	s := value.Submission
	if !validUTC(s.DispatchedAt) || !validUTC(s.ReceivedAt) || s.DispatchedAt.Before(value.Claim.Descriptor.TimeCreated) ||
		s.ReceivedAt.Before(s.DispatchedAt) || value.RecordedAt.Before(s.ReceivedAt) ||
		(s.ResponseSHA256 != "" && !sha256Pattern.MatchString(s.ResponseSHA256)) {
		return invalidBootstrapRecord("cleanup submission time or response")
	}
	hasOperation := s.OperationID != "" || s.OperationName != "" || s.OperationStatus != "" || s.InsertTime != nil || s.EndTime != nil
	if !hasOperation {
		if s.TransportSucceeded {
			return invalidBootstrapRecord("cleanup submission missing operation")
		}
		return nil
	}
	if s.ResponseSHA256 == "" || !validComputeIncarnation(s.OperationID) || !validComputeName(s.OperationName) ||
		s.InsertTime == nil || !validUTC(*s.InsertTime) || s.InsertTime.Before(s.DispatchedAt) || s.InsertTime.After(s.ReceivedAt) {
		return invalidBootstrapRecord("cleanup submission operation")
	}
	switch s.OperationStatus {
	case "PENDING", "RUNNING":
		if s.EndTime != nil {
			return invalidBootstrapRecord("cleanup submission unfinished operation")
		}
	case "DONE":
		if s.EndTime == nil || !validUTC(*s.EndTime) || s.EndTime.Before(*s.InsertTime) || s.EndTime.After(s.ReceivedAt) {
			return invalidBootstrapRecord("cleanup submission completion")
		}
	default:
		return invalidBootstrapRecord("cleanup submission status")
	}
	return nil
}

func ParseBootstrapNetworkCleanupSubmissionV1(encoded []byte) (BootstrapNetworkCleanupSubmissionV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapNetworkCleanupSubmissionV1{})
	if err != nil {
		return BootstrapNetworkCleanupSubmissionV1{}, err
	}
	return *value, nil
}

func networkCleanupSubmissionObjectName(environment, operationID, resourceID string) (AuditObjectName, error) {
	base, err := bootstrapOperationBase(environment, operationID)
	if err != nil || !canonicalIDPattern.MatchString(resourceID) {
		return AuditObjectName{}, invalidName("network cleanup submission")
	}
	return AuditObjectName{value: fmt.Sprintf("%s/cleanup/%s-submission.json", base, resourceID)}, nil
}

// RecordSubmission consumes the submission writer before its create-only
// upload. An ambiguous upload or readback cannot be retried or promoted to a
// verified cleanup. Use an independent bounded context after call cancellation.
func (claim *NetworkCleanupClaim) RecordSubmission(ctx context.Context, submission NetworkCleanupSubmission, now time.Time) (RecordRefV1, error) {
	if claim == nil || claim.store == nil || ctx == nil {
		return RecordRefV1{}, ErrInvalidStoreRequest
	}
	claim.mutex.Lock()
	defer claim.mutex.Unlock()
	if !claim.dispatched || claim.submitted || claim.completed {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup submission dispatch")
	}
	record, err := claim.Record()
	if err != nil || record.RequestID == "" || (record.Authorization.Phase != bootstrap.IntentNetwork && record.Authorization.Phase != bootstrap.IntentSubnet) {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup submission claim")
	}
	result := BootstrapNetworkCleanupSubmissionV1{Schema: networkCleanupSchema + "/submission", Claim: claim.ref,
		IncarnationID: record.Resource.NetworkCreation.IncarnationID, RequestID: record.RequestID,
		Submission: submission, RecordedAt: now}
	encoded, err := sealBootstrapRecord(&result)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := networkCleanupSubmissionObjectName(record.Authorization.Environment, record.Authorization.OperationID, record.Resource.ResourceID)
	if err != nil {
		return RecordRefV1{}, err
	}
	claim.submitted = true
	descriptor, err := claim.store.audit.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := claim.store.audit.Read(ctx, name)
	if err != nil || descriptor.Generation == 0 || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup submission readback")
	}
	claim.submissionRef = RecordRefV1{Name: name.String(), Descriptor: ProviderDescriptor(descriptor), RecordSHA256: result.RecordSHA256}
	claim.submission = &result
	return claim.submissionRef, nil
}
