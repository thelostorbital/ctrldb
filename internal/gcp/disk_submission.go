// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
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

// observeSubmittedDisk derives the creation timestamp only from a read of the
// submitted numeric disk ID, then verifies the original completed operation and
// repeated disk state. It never looks up an operation or disk by a guessed name.
// Pending/ambiguous outcomes remain errors; the durable caller retains its
// submission and decides when to observe that same original operation again.
func (c *ReadClient) observeSubmittedDisk(ctx context.Context, s diskSubmission, request provision.DiskCreationRequest) (diskInsertionObservation, error) {
	var result diskInsertionObservation
	fail := func() (diskInsertionObservation, error) {
		result.observedAt = time.Time{}
		result.validUntil = time.Time{}
		return result, &ReadError{kind: ReadFailureIdentity, source: "submitted disk readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || len(s.response) == 0 || request.Project != s.target.Project || request.Zone != s.target.Zone || !bytes.Equal(request.Body, s.target.Body) {
		return fail()
	}
	request.Body = bytes.Clone(request.Body)
	request.CreationPermissions = append([]provision.PermissionTarget(nil), request.CreationPermissions...)
	if request.ExpectedImage != nil {
		image := *request.ExpectedImage
		request.ExpectedImage = &image
	}
	started := c.clock().UTC()
	until := started.Add(c.evidenceTTL)
	if started.Before(s.receivedAt) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project, zone: s.target.Zone})
	if err != nil {
		return fail()
	}
	raw, err := c.run(ctx, "submitted disk identity", hostDiskArguments(common, "disks", s.diskID, provisionedDiskProjection))
	if err != nil {
		return fail()
	}
	var wire provisionedDiskWire
	if decodeNetworkProviderJSON(raw, &wire) != nil {
		return fail()
	}
	created, err := time.Parse(time.RFC3339Nano, wire.Created)
	if err != nil {
		return fail()
	}
	id := ComputeIdentity{ID: wire.ID, Name: wire.Name, CreatedAt: created}
	attempt, err := s.readbackAttempt(request, id, c.clock().UTC())
	if err != nil {
		return fail()
	}
	_, body, err := provisionedDiskInputs(s.target.Account, request, id, c.clock().UTC())
	if err != nil {
		return fail()
	}
	before, err := matchProvisionedDisk(raw, request, id, body)
	if err != nil {
		return fail()
	}
	result, err = c.observeProvisionedDiskInsertion(ctx, attempt)
	if err != nil {
		return result, err
	}
	var observed struct{ Disk json.RawMessage }
	finished := c.clock().UTC()
	if json.Unmarshal(result.disk.JSON(), &observed) != nil || !bytes.Equal(before, observed.Disk) || ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	result.observedAt = started
	if until.Before(result.validUntil) {
		result.validUntil = until
	}
	return result, nil
}
