// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// A submission binds the direct insert response to the original regional router/NAT request. It
// proves neither completion nor ownership. The dispatcher must durably retain
// the original response even when parsing fails, and must never replace it with
// an operation found by listing. Parent NetworkID is retained from the original
// request but the actual attachment still needs independent readback. No field
// grants mutation or cleanup authority.
type routerSubmission struct {
	target                                           sdkRouterInsertTarget
	operationID, operationName, routerID, routerName string
	dispatchedAt, receivedAt                         time.Time
	response                                         []byte
}

type routerSubmissionWire = subnetSubmissionWire

func parseRouterSubmission(raw []byte, target sdkRouterInsertTarget, dispatchedAt, receivedAt time.Time) (routerSubmission, error) {
	fail := func() (routerSubmission, error) { return routerSubmission{}, errRouterInsert }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var w routerSubmissionWire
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
	var body provisionedRouterBody
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	scope := "projects/" + target.Project + "/regions/" + target.Region
	if !computeSelfLinkMatches(w.Region, scope) || w.Kind != "compute#operation" || !validNetworkID(w.ID) || !validNetworkID(w.TargetID) || !networkNamePattern.MatchString(w.Name) || !computeSelfLinkMatches(w.SelfLink, scope+"/operations/"+w.Name) || !computeSelfLinkMatches(w.TargetLink, scope+"/routers/"+body.Name) || w.ClientOperationID != target.RequestID || w.User != target.Account || w.OperationType != "insert" || len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.Progress < 0 || w.Progress > 100 || w.InsertTime.IsZero() || w.InsertTime.Before(dispatchedAt) || w.InsertTime.After(receivedAt) {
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
	return routerSubmission{target: target, operationID: w.ID, operationName: w.Name, routerID: w.TargetID, routerName: body.Name, dispatchedAt: dispatchedAt, receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}
