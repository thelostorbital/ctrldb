// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// instanceDeletionSubmission binds the direct DELETE response to its numeric
// selector and request UUID. It is forensic evidence, not cleanup authority,
// a completed deletion, or proof that the original VM and disks are absent.
type instanceDeletionSubmission struct {
	target                     sdkInstanceDeleteIDTarget
	operationID, operationName string
	dispatchedAt, receivedAt   time.Time
	response                   []byte
}

func parseInstanceDeletionSubmission(raw []byte, target sdkInstanceDeleteIDTarget, dispatchedAt, receivedAt time.Time) (instanceDeletionSubmission, error) {
	fail := func() (instanceDeletionSubmission, error) { return instanceDeletionSubmission{}, errInstanceDeleteID }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 ||
		!backupAuditExactJSON(raw, "id name selfLink targetId targetLink operationType status user insertTime endTime error clientOperationId zone httpErrorStatusCode httpErrorMessage kind progress startTime") {
		return fail()
	}
	var fields map[string]json.RawMessage
	var op instanceSubmissionWire
	if json.Unmarshal(raw, &fields) != nil || decodeNetworkProviderJSON(raw, &op) != nil {
		return fail()
	}
	if _, present := fields["progress"]; !present {
		return fail()
	}
	zone := "projects/" + target.Project + "/zones/" + target.Zone
	if op.Kind != "compute#operation" || !validNetworkID(op.ID) || !networkNamePattern.MatchString(op.Name) ||
		!computeSelfLinkMatches(op.SelfLink, zone+"/operations/"+op.Name) ||
		op.TargetID != target.InstanceID || !computeSelfLinkMatches(op.TargetLink, zone+"/instances/"+target.InstanceID) ||
		!computeSelfLinkMatches(op.Zone, zone) || op.ClientOperationID != target.RequestID || op.User != target.Account ||
		op.OperationType != "delete" || len(op.Error) != 0 || op.HTTPErrorStatusCode != 0 || op.HTTPErrorMessage != "" ||
		op.Progress < 0 || op.Progress > 100 || op.InsertTime.IsZero() ||
		op.InsertTime.Before(dispatchedAt) || op.InsertTime.After(receivedAt) {
		return fail()
	}
	if !op.StartTime.IsZero() && (op.StartTime.Before(op.InsertTime) || op.StartTime.After(receivedAt)) {
		return fail()
	}
	switch op.Status {
	case "PENDING", "RUNNING":
		if !op.EndTime.IsZero() {
			return fail()
		}
	case "DONE":
		if op.EndTime.IsZero() || op.EndTime.Before(op.InsertTime) || op.EndTime.After(receivedAt) ||
			(!op.StartTime.IsZero() && op.EndTime.Before(op.StartTime)) {
			return fail()
		}
	default:
		return fail()
	}
	return instanceDeletionSubmission{target: target, operationID: op.ID, operationName: op.Name,
		dispatchedAt: dispatchedAt, receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}
