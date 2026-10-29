// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// deleteClaimedSubnetByID is entered only with an immutable, one-use cleanup
// claim. Its caller records the direct response before any polling. A failed
// response, journal write, or readback leaves the outcome unknown; no retry or
// name-based fallback is available.
func (client *NetworkClient) deleteClaimedSubnetByID(ctx context.Context, item compensableNetworkResource, requestID string, authorize func() error, record func(control.NetworkCleanupSubmission) error) (*NetworkDeletionEvidence, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || item.expected.resource.Kind != bootstrap.ResourceSubnetwork ||
		!diskInsertRequestID.MatchString(requestID) || authorize == nil || record == nil {
		return nil, networkError(NetworkFailureInvalid, "numeric subnet cleanup admission")
	}
	boundary, ok := client.boundary.(*processBoundary)
	if !ok || client.clock == nil {
		return nil, networkError(NetworkFailureUnsupported, "numeric subnet cleanup boundary")
	}
	expected, proof := item.expected, item.record.CreationEvidence
	if proof == nil || proof.IncarnationID != item.record.IncarnationID || !validNetworkID(proof.IncarnationID) ||
		!validNetworkID(proof.OperationID) || !networkNamePattern.MatchString(proof.OperationName) ||
		len(proof.Routes) != 1 || !validNetworkID(proof.Routes[0].IncarnationID) ||
		!networkNamePattern.MatchString(proof.Routes[0].Name) || proof.InsertTime.IsZero() ||
		proof.CreationTime.IsZero() || proof.EndTime.Before(proof.CreationTime) || proof.EndTime.After(client.clock().UTC()) {
		return nil, networkError(NetworkFailureUnsupported, "numeric subnet cleanup creation evidence")
	}
	request := runner.Request{Executable: client.executable, Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
		Timeout: 10 * time.Second, StdoutLimitBytes: 8192, StderrLimitBytes: 1024}
	runtime, err := discoverSDKRuntime(ctx, boundary, request)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, "numeric subnet cleanup SDK")
	}
	readTimeout := client.commandTimeout
	if readTimeout > sdkCallTimeout {
		readTimeout = sdkCallTimeout
	}
	reader := &ReadClient{googleIdentity: client.googleIdentity, boundary: boundary, executable: client.executable,
		environment: append([]runner.EnvironmentVariable(nil), client.environment...), commandTimeout: readTimeout, clock: client.clock}
	common, _, err := reader.readIdentity(ctx, commandContext{account: expected.command.account, project: expected.command.project,
		region: expected.command.region})
	if err != nil || !validNetworkID(common.projectNumber) {
		return nil, networkError(NetworkFailureAuthorization, "numeric subnet cleanup project identity")
	}
	if err := client.verifyOriginalNetworkInsertion(ctx, expected, proof); err != nil {
		return nil, err
	}
	if err := client.requireOriginalSubnetRoute(ctx, expected, *proof); err != nil {
		return nil, err
	}
	if err := client.requireNoSubnetDependents(ctx, expected); err != nil {
		return nil, err
	}
	pending := globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected),
		"--filter=targetId="+proof.IncarnationID+" AND status!=DONE", "--format=json(id)")
	data, err := client.run(ctx, pending, "numeric subnet pending operations")
	if err != nil || !emptyNetworkInventory(data) {
		return nil, expected.drift("subnet operation remains active or unverified")
	}
	observed, err := client.observe(ctx, expected, false)
	if err != nil {
		return nil, err
	}
	if !observed.present || observed.incarnationID != proof.IncarnationID {
		return nil, expected.drift("subnet changed before numeric deletion")
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	target := sdkSubnetDeleteIDTarget{Account: expected.command.account, Project: expected.command.project,
		Region: expected.command.region, SubnetID: proof.IncarnationID, SubnetName: expected.resource.Name, RequestID: requestID}
	dispatchedAt := client.clock().UTC()
	raw, transportErr := boundary.deleteProvisionedSubnetByID(ctx, runtime, target)
	receivedAt := client.clock().UTC()
	submission, parseErr := parseSubnetDeletionSubmission(raw, target, dispatchedAt, receivedAt)
	evidence := control.NetworkCleanupSubmission{DispatchedAt: dispatchedAt, ReceivedAt: receivedAt,
		TransportSucceeded: transportErr == nil && parseErr == nil}
	if len(raw) > 0 {
		sum := sha256.Sum256(raw)
		evidence.ResponseSHA256 = hex.EncodeToString(sum[:])
	}
	if parseErr == nil {
		var op subnetSubmissionWire
		if json.Unmarshal(raw, &op) != nil {
			return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion response", domain.MutationUnknown)
		}
		evidence.OperationID, evidence.OperationName, evidence.OperationStatus = submission.operationID, submission.operationName, op.Status
		evidence.InsertTime = &op.InsertTime
		if !op.EndTime.IsZero() {
			evidence.EndTime = &op.EndTime
		}
	}
	if err := record(evidence); err != nil {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion submission not durable", domain.MutationUnknown)
	}
	if transportErr != nil || parseErr != nil || ctx.Err() != nil {
		return nil, networkMutationError(NetworkFailureProcess, "numeric subnet deletion outcome requires investigation", domain.MutationUnknown)
	}
	until, ok := ctx.Deadline()
	if !ok || !client.clock().UTC().Before(until) {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion deadline", domain.MutationUnknown)
	}
	if maximum := receivedAt.Add(15 * time.Minute); maximum.Before(until) {
		until = maximum
	}
	readback, readErr := reader.observeNumericSubnetDeletion(ctx, submission, common.projectNumber, &proof.Routes[0], until, 200*time.Millisecond)
	if len(readback.operation) == 0 {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion original operation", domain.MutationUnknown)
	}
	completed, err := parseSubnetDeletionSubmission(readback.operation, target, dispatchedAt, client.clock().UTC())
	if err != nil || completed.operationID != submission.operationID || completed.operationName != submission.operationName {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion operation changed", domain.MutationUnknown)
	}
	var op subnetSubmissionWire
	if json.Unmarshal(readback.operation, &op) != nil || op.Status != "DONE" {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion incomplete", domain.MutationUnknown)
	}
	receipt := &NetworkDeletionEvidence{IncarnationID: proof.IncarnationID, OperationID: op.ID, OperationName: op.Name,
		InsertTime: op.InsertTime.UTC(), EndTime: op.EndTime.UTC()}
	if readErr != nil {
		return receipt, networkMutationError(NetworkFailureUnverified, "numeric subnet deletion inventory", domain.MutationOccurred)
	}
	return receipt, nil
}
