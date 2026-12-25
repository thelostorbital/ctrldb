// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// A submission binds the direct insert response to the original regional subnet request. It
// proves neither completion nor ownership. The dispatcher must durably retain
// the original response even when parsing fails, and must never replace it with
// an operation found by listing. Parent NetworkID is retained from the original
// request but the actual attachment still needs independent readback. No field
// grants mutation or cleanup authority.
type subnetSubmission struct {
	target                                           sdkSubnetInsertTarget
	operationID, operationName, subnetID, subnetName string
	dispatchedAt, receivedAt                         time.Time
	response                                         []byte
}

type subnetSubmissionWire struct {
	Region string `json:"region"`
	networkInsertionWire
	ClientOperationID   string    `json:"clientOperationId"`
	HTTPErrorStatusCode int       `json:"httpErrorStatusCode,omitempty"`
	HTTPErrorMessage    string    `json:"httpErrorMessage,omitempty"`
	Kind                string    `json:"kind"`
	Progress            int       `json:"progress"`
	StartTime           time.Time `json:"startTime"`
}

func parseSubnetSubmission(raw []byte, target sdkSubnetInsertTarget, dispatchedAt, receivedAt time.Time) (subnetSubmission, error) {
	fail := func() (subnetSubmission, error) { return subnetSubmission{}, errSubnetInsert }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var w subnetSubmissionWire
	if decodeNetworkProviderJSON(raw, &w) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	allowed := map[string]bool{}
	for _, k := range []string{"id", "name", "selfLink", "targetId", "targetLink", "operationType", "status", "user", "insertTime", "endTime", "error", "clientOperationId", "httpErrorStatusCode", "httpErrorMessage", "kind", "progress", "startTime", "region"} {
		allowed[k] = true
	}
	for k, v := range fields {
		if !allowed[k] || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	var body provisionedSubnetBody
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	scope := "projects/" + target.Project + "/regions/" + target.Region
	if !computeSelfLinkMatches(w.Region, scope) || w.Kind != "compute#operation" || !validNetworkID(w.ID) || !validNetworkID(w.TargetID) || !networkNamePattern.MatchString(w.Name) || !computeSelfLinkMatches(w.SelfLink, scope+"/operations/"+w.Name) || !computeSelfLinkMatches(w.TargetLink, scope+"/subnetworks/"+body.Name) || w.ClientOperationID != target.RequestID || w.User != target.Account || w.OperationType != "insert" || len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.Progress < 0 || w.Progress > 100 || w.InsertTime.IsZero() || w.InsertTime.Before(dispatchedAt) || w.InsertTime.After(receivedAt) {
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
		if w.EndTime.IsZero() || w.EndTime.Before(w.InsertTime) || w.EndTime.After(receivedAt) || (!w.StartTime.IsZero() && w.EndTime.Before(w.StartTime)) {
			return fail()
		}
	default:
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	return subnetSubmission{target: target, operationID: w.ID, operationName: w.Name, subnetID: w.TargetID, subnetName: body.Name, dispatchedAt: dispatchedAt, receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}
