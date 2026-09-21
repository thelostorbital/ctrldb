// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Kept private until the production dispatcher can provide these values from
// its durable pre-dispatch intent and original insert response. Supplying a
// matching operation found by listing is not evidence of this session's work.
// No caller can turn this readback into deletion or attachment authority.
type diskInsertAttempt struct {
	Account                               string
	Request                               provision.DiskCreationRequest
	Disk                                  ComputeIdentity
	OperationID, OperationName, RequestID string
	DispatchedAt                          time.Time
}
type diskInsertionObservation struct {
	operation              []byte
	disk                   ProvisionedDiskObservation
	observedAt, validUntil time.Time
}

var diskInsertRequestID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const diskInsertionProjection = "id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error,clientOperationId,zone,httpErrorStatusCode,httpErrorMessage"

type diskInsertionWire struct {
	networkInsertionWire
	ClientOperationID   string `json:"clientOperationId"`
	Zone                string `json:"zone"`
	HTTPErrorStatusCode int    `json:"httpErrorStatusCode,omitempty"`
	HTTPErrorMessage    string `json:"httpErrorMessage,omitempty"`
}

func validDiskInsertAttempt(a diskInsertAttempt, now time.Time) bool {
	_, _, err := provisionedDiskInputs(a.Account, a.Request, a.Disk, now)
	return err == nil && validNetworkID(a.OperationID) && networkNamePattern.MatchString(a.OperationName) && diskInsertRequestID.MatchString(a.RequestID) && !a.DispatchedAt.IsZero() && !a.DispatchedAt.After(a.Disk.CreatedAt) && !a.DispatchedAt.After(now)
}
func parseDiskInsertion(raw []byte, a diskInsertAttempt, now time.Time) ([]byte, error) {
	var w diskInsertionWire
	if !validDiskInsertAttempt(a, now) || decodeNetworkProviderJSON(raw, &w) != nil {
		return nil, errInvalidJSON
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, errInvalidJSON
	}
	allowed := map[string]bool{}
	for _, key := range strings.Split(diskInsertionProjection, ",") {
		allowed[key] = true
	}
	for key, value := range fields {
		if !allowed[key] || bytes.Equal(value, []byte("null")) {
			return nil, errInvalidJSON
		}
	}
	zone := "projects/" + a.Request.Project + "/zones/" + a.Request.Zone
	if w.ID != a.OperationID || w.Name != a.OperationName || !computeSelfLinkMatches(w.SelfLink, zone+"/operations/"+a.OperationName) || !computeSelfLinkMatches(w.Zone, zone) || w.TargetID != a.Disk.ID || !computeSelfLinkMatches(w.TargetLink, zone+"/disks/"+a.Disk.Name) || w.ClientOperationID != a.RequestID || w.User != a.Account || w.OperationType != "insert" || w.Status != "DONE" || len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.InsertTime.IsZero() || w.InsertTime.Before(a.DispatchedAt) || w.InsertTime.After(a.Disk.CreatedAt) || w.EndTime.Before(a.Disk.CreatedAt) || w.EndTime.Before(w.InsertTime) || w.EndTime.After(now) {
		return nil, errInvalidJSON
	}
	return json.Marshal(w)
}

// Completed operation evidence survives a later disk-read or clock failure.
// Success requires unchanged original operation evidence bracketing the exact
// disk observer. This function neither polls/retries nor reconstructs custody.
func (c *ReadClient) observeProvisionedDiskInsertion(ctx context.Context, a diskInsertAttempt) (diskInsertionObservation, error) {
	var result diskInsertionObservation
	fail := func() (diskInsertionObservation, error) {
		return result, &ReadError{kind: ReadFailureIdentity, source: "provisioned disk insertion readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	// Detach the expected request before dispatching any provider read.
	a.Request.Body = bytes.Clone(a.Request.Body)
	a.Request.CreationPermissions = append([]provision.PermissionTarget(nil), a.Request.CreationPermissions...)
	if a.Request.ExpectedImage != nil {
		image := *a.Request.ExpectedImage
		a.Request.ExpectedImage = &image
	}
	started := c.clock().UTC()
	if !validDiskInsertAttempt(a, started) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: a.Account, project: a.Request.Project, zone: a.Request.Zone})
	if err != nil {
		return fail()
	}
	args := append(globalArguments(common, "compute", "operations", "describe", a.OperationName), "--zone="+a.Request.Zone, "--format=json("+diskInsertionProjection+")")
	read := func() ([]byte, error) {
		raw, err := c.run(ctx, "disk insert operation", args)
		if err != nil {
			return nil, err
		}
		return parseDiskInsertion(raw, a, c.clock().UTC())
	}
	operation, err := read()
	if err != nil {
		return fail()
	}
	result.operation = bytes.Clone(operation)
	disk, err := c.ObserveProvisionedDisk(ctx, a.Account, a.Request, a.Disk)
	if err != nil {
		return fail()
	}
	result.disk = disk
	after, err := read()
	if err != nil || !bytes.Equal(after, operation) {
		return fail()
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) || !disk.Matches(a.Account, a.Request, a.Disk, finished) {
		return fail()
	}
	result.observedAt = started
	result.validUntil = until
	if disk.validUntil.Before(result.validUntil) {
		result.validUntil = disk.validUntil
	}
	return result, nil
}
