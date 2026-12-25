// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// networkDeletionSubmission binds only the direct DELETE response to the
// original numeric selector and request UUID. It is forensic evidence, not
// deletion approval, successful completion, or proof of inventory absence.
type networkDeletionSubmission struct {
	target                     sdkNetworkDeleteIDTarget
	operationID, operationName string
	dispatchedAt, receivedAt   time.Time
	response                   []byte
}

func parseNetworkDeletionSubmission(raw []byte, target sdkNetworkDeleteIDTarget, dispatchedAt, receivedAt time.Time) (networkDeletionSubmission, error) {
	fail := func() (networkDeletionSubmission, error) { return networkDeletionSubmission{}, errNetworkDeleteID }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var op networkSubmissionWire
	if decodeNetworkProviderJSON(raw, &op) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	allowed := map[string]bool{}
	for _, key := range []string{"id", "name", "selfLink", "targetId", "targetLink", "operationType", "status", "user", "insertTime", "endTime", "error", "clientOperationId", "httpErrorStatusCode", "httpErrorMessage", "kind", "progress", "startTime"} {
		allowed[key] = true
	}
	for key, value := range fields {
		if !allowed[key] || bytes.Equal(value, []byte("null")) {
			return fail()
		}
	}
	if _, present := fields["progress"]; !present {
		return fail()
	}
	scope := networkProvider(target.Project, "global")
	if op.Kind != "compute#operation" || !validNetworkID(op.ID) || !networkNamePattern.MatchString(op.Name) || !computeSelfLinkMatches(op.SelfLink, scope+"/operations/"+op.Name) || op.TargetID != target.NetworkID || !computeSelfLinkMatches(op.TargetLink, scope+"/networks/"+target.NetworkID) || op.ClientOperationID != target.RequestID || op.User != target.Account || op.OperationType != "delete" || len(op.Error) != 0 || op.HTTPErrorStatusCode != 0 || op.HTTPErrorMessage != "" || op.Progress < 0 || op.Progress > 100 || op.InsertTime.IsZero() || op.InsertTime.Before(dispatchedAt) || op.InsertTime.After(receivedAt) {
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
		if op.EndTime.IsZero() || op.EndTime.Before(op.InsertTime) || op.EndTime.After(receivedAt) || (!op.StartTime.IsZero() && op.EndTime.Before(op.StartTime)) {
			return fail()
		}
	default:
		return fail()
	}
	return networkDeletionSubmission{target: target, operationID: op.ID, operationName: op.Name, dispatchedAt: dispatchedAt, receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}
