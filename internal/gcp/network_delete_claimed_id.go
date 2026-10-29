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

// deleteClaimedNetworkByID is only called from CompensateNetworkClaim. The
// immutable cleanup claim contains the request UUID and original creation
// custody. All read-only proof and local SDK discovery finish before the
// callback consumes the remote one-use dispatch claim.
func (client *NetworkClient) deleteClaimedNetworkByID(ctx context.Context, item compensableNetworkResource, requestID string, authorize func() error, record func(control.NetworkCleanupSubmission) error) (*NetworkDeletionEvidence, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || item.expected.resource.Kind != bootstrap.ResourceNetwork ||
		!diskInsertRequestID.MatchString(requestID) || authorize == nil || record == nil {
		return nil, networkError(NetworkFailureInvalid, "numeric cleanup admission")
	}
	boundary, ok := client.boundary.(*processBoundary)
	if !ok || client.clock == nil {
		return nil, networkError(NetworkFailureUnsupported, "numeric cleanup boundary")
	}
	expected, proof := item.expected, item.record.CreationEvidence
	if proof == nil || proof.IncarnationID != item.record.IncarnationID || !validNetworkID(proof.IncarnationID) ||
		!validNetworkID(proof.OperationID) || !networkNamePattern.MatchString(proof.OperationName) ||
		len(proof.Routes) != 1 || !validNetworkID(proof.Routes[0].IncarnationID) ||
		!networkNamePattern.MatchString(proof.Routes[0].Name) || proof.InsertTime.IsZero() ||
		proof.CreationTime.IsZero() || proof.EndTime.Before(proof.CreationTime) || proof.EndTime.After(client.clock().UTC()) {
		return nil, networkError(NetworkFailureUnsupported, "numeric cleanup creation evidence")
	}
	request := runner.Request{Executable: client.executable, Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
		Timeout: 10 * time.Second, StdoutLimitBytes: 8192, StderrLimitBytes: 1024}
	runtime, err := discoverSDKRuntime(ctx, boundary, request)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, "numeric cleanup SDK")
	}
	readTimeout := client.commandTimeout
	if readTimeout > sdkCallTimeout {
		readTimeout = sdkCallTimeout
	}
	reader := &ReadClient{googleIdentity: client.googleIdentity, boundary: boundary, executable: client.executable, environment: append([]runner.EnvironmentVariable(nil), client.environment...),
		commandTimeout: readTimeout, clock: client.clock}
	common, _, err := reader.readIdentity(ctx, commandContext{account: expected.command.account, project: expected.command.project})
	if err != nil || !validNetworkID(common.projectNumber) {
		return nil, networkError(NetworkFailureAuthorization, "numeric cleanup project identity")
	}
	if err := client.verifyOriginalNetworkInsertion(ctx, expected, proof); err != nil {
		return nil, err
	}
	routes, err := client.observeCreatedNetworkRoutes(ctx, expected, *proof)
	if err != nil {
		return nil, err
	}
	if routes[0] != proof.Routes[0] {
		return nil, expected.drift("automatic route changed")
	}
	{
		data, err := client.readNetworkSubnetDependencies(ctx, expected, expected.resource.ID+" numeric deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
		data, err = client.readNetworkRouterDependencies(ctx, expected, expected.resource.ID+" numeric deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
		data, err = client.readNetworkFirewallDependencies(ctx, expected, expected.resource.ID+" numeric deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}

	}
	for _, query := range [][]string{
		globalArguments(expected.command, "compute", "operations", "list", "--global",
			"--filter=targetLink=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID+" AND status!=DONE", "--format=json(id)"),
	} {
		data, err := client.run(ctx, query, expected.resource.ID+" numeric deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
	}
	observed, err := client.observe(ctx, expected, false)
	if err != nil {
		return nil, err
	}
	if !observed.present || observed.incarnationID != proof.IncarnationID {
		return nil, expected.drift("changed before numeric deletion")
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	target := sdkNetworkDeleteIDTarget{Account: expected.command.account, Project: expected.command.project,
		NetworkID: proof.IncarnationID, RequestID: requestID}
	dispatchedAt := client.clock().UTC()
	raw, transportErr := boundary.deleteProvisionedNetworkByID(ctx, runtime, target)
	receivedAt := client.clock().UTC()
	submission, parseErr := parseNetworkDeletionSubmission(raw, target, dispatchedAt, receivedAt)
	evidence := control.NetworkCleanupSubmission{DispatchedAt: dispatchedAt, ReceivedAt: receivedAt,
		TransportSucceeded: transportErr == nil && parseErr == nil}
	if len(raw) > 0 {
		sum := sha256.Sum256(raw)
		evidence.ResponseSHA256 = hex.EncodeToString(sum[:])
	}
	if parseErr == nil {
		var op networkSubmissionWire
		if json.Unmarshal(raw, &op) != nil {
			return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion response", domain.MutationUnknown)
		}
		evidence.OperationID, evidence.OperationName, evidence.OperationStatus = submission.operationID, submission.operationName, op.Status
		evidence.InsertTime = &op.InsertTime
		if !op.EndTime.IsZero() {
			evidence.EndTime = &op.EndTime
		}
	}
	if err := record(evidence); err != nil {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion submission not durable", domain.MutationUnknown)
	}
	if transportErr != nil || parseErr != nil || ctx.Err() != nil {
		return nil, networkMutationError(NetworkFailureProcess, "numeric deletion outcome requires investigation", domain.MutationUnknown)
	}
	until, ok := ctx.Deadline()
	if !ok || !client.clock().UTC().Before(until) {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion deadline", domain.MutationUnknown)
	}
	if maximum := receivedAt.Add(15 * time.Minute); maximum.Before(until) {
		until = maximum
	}
	readback, readErr := reader.observeOriginalNetworkDeletion(ctx, submission, common.projectNumber, expected.resource.Name,
		proof.Routes[0].IncarnationID, proof.Routes[0].Name, until, 200*time.Millisecond)
	if len(readback.operation) == 0 {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion original operation", domain.MutationUnknown)
	}
	completed, err := parseNetworkDeletionSubmission(readback.operation, target, dispatchedAt, client.clock().UTC())
	if err != nil || completed.operationID != submission.operationID || completed.operationName != submission.operationName {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion original operation changed", domain.MutationUnknown)
	}
	var op networkSubmissionWire
	if json.Unmarshal(readback.operation, &op) != nil || op.Status != "DONE" {
		return nil, networkMutationError(NetworkFailureUnverified, "numeric deletion incomplete", domain.MutationUnknown)
	}
	receipt := &NetworkDeletionEvidence{IncarnationID: proof.IncarnationID, OperationID: op.ID, OperationName: op.Name,
		InsertTime: op.InsertTime.UTC(), EndTime: op.EndTime.UTC()}
	if readErr != nil {
		return receipt, networkMutationError(NetworkFailureUnverified, "numeric deletion inventory", domain.MutationOccurred)
	}
	return receipt, nil
}
