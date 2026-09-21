// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// A submission binds the direct insert response to the original request. It
// proves neither completion nor ownership. The dispatcher must durably retain
// the original response even when parsing fails, and must never replace it with
// an operation found by listing. No field grants mutation or cleanup authority.
type diskSubmission struct {
	target                                       sdkDiskInsertTarget
	operationID, operationName, diskID, diskName string
	dispatchedAt, receivedAt                     time.Time
	response                                     []byte
}

type diskSubmissionWire struct {
	diskInsertionWire
	Kind      string    `json:"kind"`
	Progress  int       `json:"progress"`
	StartTime time.Time `json:"startTime"`
}

func parseDiskSubmission(raw []byte, target sdkDiskInsertTarget, dispatchedAt, receivedAt time.Time) (diskSubmission, error) {
	fail := func() (diskSubmission, error) { return diskSubmission{}, errDiskInsert }
	if !target.valid() || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) || len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var w diskSubmissionWire
	if decodeNetworkProviderJSON(raw, &w) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	allowed := map[string]bool{}
	for _, k := range []string{"id", "name", "selfLink", "targetId", "targetLink", "operationType", "status", "user", "insertTime", "endTime", "error", "clientOperationId", "zone", "httpErrorStatusCode", "httpErrorMessage", "kind", "progress", "startTime"} {
		allowed[k] = true
	}
	for k, v := range fields {
		if !allowed[k] || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	var body provisionedDiskBody
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	zone := "projects/" + target.Project + "/zones/" + target.Zone
	if w.Kind != "compute#operation" || !validNetworkID(w.ID) || !validNetworkID(w.TargetID) || !networkNamePattern.MatchString(w.Name) || !computeSelfLinkMatches(w.SelfLink, zone+"/operations/"+w.Name) || !computeSelfLinkMatches(w.TargetLink, zone+"/disks/"+body.Name) || !computeSelfLinkMatches(w.Zone, zone) || w.ClientOperationID != target.RequestID || w.User != target.Account || w.OperationType != "insert" || len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.Progress < 0 || w.Progress > 100 || w.InsertTime.IsZero() || w.InsertTime.Before(dispatchedAt) || w.InsertTime.After(receivedAt) {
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
	return diskSubmission{target: target, operationID: w.ID, operationName: w.Name, diskID: w.TargetID, diskName: body.Name, dispatchedAt: dispatchedAt, receivedAt: receivedAt, response: bytes.Clone(raw)}, nil
}

// Bind subsequent readback to the submitted operation and disk incarnation.
// The disk's creation time must come from an independent numeric-ID read. This
// does not infer that time from the operation or fabricate completed evidence.
func (s diskSubmission) readbackAttempt(request provision.DiskCreationRequest, disk ComputeIdentity, now time.Time) (diskInsertAttempt, error) {
	if len(s.response) == 0 || now.Before(s.receivedAt) || request.Project != s.target.Project || request.Zone != s.target.Zone || !bytes.Equal(request.Body, s.target.Body) || disk.ID != s.diskID || disk.Name != s.diskName {
		return diskInsertAttempt{}, errDiskInsert
	}
	request.Body = bytes.Clone(request.Body)
	request.CreationPermissions = append([]provision.PermissionTarget(nil), request.CreationPermissions...)
	if request.ExpectedImage != nil {
		image := *request.ExpectedImage
		request.ExpectedImage = &image
	}
	a := diskInsertAttempt{Account: s.target.Account, Request: request, Disk: disk, OperationID: s.operationID, OperationName: s.operationName, RequestID: s.target.RequestID, DispatchedAt: s.dispatchedAt}
	if !validDiskInsertAttempt(a, now) {
		return diskInsertAttempt{}, errDiskInsert
	}
	return a, nil
}
