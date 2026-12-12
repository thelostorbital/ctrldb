// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// instanceSubmission binds the direct insert response to the reviewed request.
// It is not proof of a completed operation, a created VM, or cleanup custody.
// A caller must durably retain the original bytes even if parsing fails.
type instanceSubmission struct {
	target                                               sdkInstanceInsertTarget
	operationID, operationName, instanceID, instanceName string
	dispatchedAt, receivedAt                             time.Time
	response                                             []byte
}

type instanceSubmissionWire struct {
	diskInsertionWire
	Kind      string    `json:"kind"`
	Progress  int       `json:"progress"`
	StartTime time.Time `json:"startTime"`
}

func parseInstanceSubmission(raw []byte, target sdkInstanceInsertTarget, dispatchedAt, receivedAt time.Time) (instanceSubmission, error) {
	fail := func() (instanceSubmission, error) { return instanceSubmission{}, errInstanceInsert }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var w instanceSubmissionWire
	if decodeNetworkProviderJSON(raw, &w) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	allowed := map[string]bool{}
	for _, key := range []string{"id", "name", "selfLink", "targetId", "targetLink", "operationType", "status", "user", "insertTime", "endTime", "error", "clientOperationId", "zone", "httpErrorStatusCode", "httpErrorMessage", "kind", "progress", "startTime"} {
		allowed[key] = true
	}
	for key, value := range fields {
		if !allowed[key] || bytes.Equal(value, []byte("null")) {
			return fail()
		}
	}
	var body struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	zone := "projects/" + target.Project + "/zones/" + target.Zone
	if w.Kind != "compute#operation" || !validNetworkID(w.ID) || !validNetworkID(w.TargetID) || !networkNamePattern.MatchString(w.Name) ||
		!computeSelfLinkMatches(w.SelfLink, zone+"/operations/"+w.Name) || !computeSelfLinkMatches(w.TargetLink, zone+"/instances/"+body.Name) ||
		!computeSelfLinkMatches(w.Zone, zone) || w.ClientOperationID != target.RequestID || w.User != target.Account || w.OperationType != "insert" ||
		len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.Progress < 0 || w.Progress > 100 ||
		w.InsertTime.IsZero() || w.InsertTime.Before(dispatchedAt) || w.InsertTime.After(receivedAt) {
		return fail()
	}
	if !w.StartTime.IsZero() && (w.StartTime.Before(w.InsertTime) || w.StartTime.After(receivedAt)) {
		return fail()
	}
	switch w.Status {
	case "PENDING", "RUNNING":
		if !w.EndTime.IsZero() {
			return fail()
		}
	case "DONE":
		if w.EndTime.IsZero() || w.EndTime.Before(w.InsertTime) || w.EndTime.After(receivedAt) ||
			(!w.StartTime.IsZero() && w.EndTime.Before(w.StartTime)) {
			return fail()
		}
	default:
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	return instanceSubmission{target: target, operationID: w.ID, operationName: w.Name,
		instanceID: w.TargetID, instanceName: body.Name, dispatchedAt: dispatchedAt,
		receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}
