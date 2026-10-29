// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// NetworkDeletionEvidence identifies a completed delete independently of the
// command's exit status. It does not by itself establish inventory absence.
type NetworkDeletionEvidence struct {
	IncarnationID string
	OperationID   string
	OperationName string
	InsertTime    time.Time
	EndTime       time.Time
}

// deleteRecordedNetwork accepts only the original creation evidence. Compute's
// network and firewall DELETE paths accept an immutable numeric ID; names cannot
// be numeric. A replacement at the old name is therefore never a delete target.
// Custom routes and network attachments are provider-enforced dependencies:
// concurrent attachment causes network deletion to fail, not an automatic
// cascade. Firewall cleanup also requires an empty workload inventory.
func (client *NetworkClient) deleteRecordedNetwork(ctx context.Context, item compensableNetworkResource, authorize func() error) (*NetworkDeletionEvidence, error) {
	expected := item.expected
	proof := item.record.CreationEvidence
	firewall := expected.resource.Kind == bootstrap.ResourceFirewall
	routeCount := 1
	if firewall {
		routeCount = 0
	}
	if !firewall && expected.resource.Kind != bootstrap.ResourceNetwork {
		return nil, networkError(NetworkFailureUnsupported, "cleanup resource kind")
	}
	if proof == nil || proof.IncarnationID != item.record.IncarnationID || !validNetworkID(proof.OperationID) ||
		!networkNamePattern.MatchString(proof.OperationName) || len(proof.Routes) != routeCount || proof.InsertTime.IsZero() ||
		proof.CreationTime.IsZero() || proof.EndTime.Before(proof.CreationTime) || proof.EndTime.After(client.clock().UTC()) {
		return nil, networkError(NetworkFailureUnsupported, "compensation requires complete creation evidence")
	}
	if err := client.verifyOriginalNetworkInsertion(ctx, expected, proof); err != nil {
		return nil, err
	}
	if !firewall {
		routes, err := client.observeCreatedNetworkRoutes(ctx, expected, *proof)
		if err != nil {
			return nil, err
		}
		if routes[0] != proof.Routes[0] {
			return nil, expected.drift("automatic route changed")
		}
	}
	// An empty list is the only accepted dependency/pre-existing operation
	// state. Lists exhaust pagination through the pinned SDK, without --limit.
	if !firewall {
		data, err := client.readNetworkSubnetDependencies(ctx, expected, expected.resource.ID+" deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
		data, err = client.readNetworkRouterDependencies(ctx, expected, expected.resource.ID+" deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
		data, err = client.readNetworkFirewallDependencies(ctx, expected, expected.resource.ID+" deletion dependencies")
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, expected.drift("deletion dependencies or operations remain")
		}

	}
	queries := [][]string{
		globalArguments(expected.command, "compute", "operations", "list", "--global",
			"--filter=targetLink=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID+" AND status!=DONE", "--format=json(id)"),
	}
	if firewall {
		if err := client.requireNoFirewallWorkloads(ctx, expected); err != nil {
			return nil, err
		}
		queries = [][]string{
			globalArguments(expected.command, "compute", "operations", "list", "--global", "--filter=targetLink=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID+" AND status!=DONE", "--format=json(id)"),
		}
	}
	for _, query := range queries {
		data, err := client.run(ctx, query, expected.resource.ID+" deletion dependencies")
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
		return nil, expected.drift("changed before deletion")
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	collection := "networks"
	if firewall {
		collection = "firewall-rules"
	}
	started := client.clock().UTC()
	result, err := client.boundary.Run(ctx, runner.Request{Executable: client.executable,
		Arguments:   globalArguments(expected.command, "compute", collection, "delete", proof.IncarnationID, "--format=json"),
		Environment: append([]runner.EnvironmentVariable(nil), client.environment...), Timeout: client.commandTimeout,
		StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit})
	if err != nil || result.ExitCode != 0 {
		return nil, networkMutationError(NetworkFailureProcess, "network delete outcome requires investigation", domain.MutationUnknown)
	}
	args := globalArguments(expected.command, "compute", "operations", "list", "--global",
		"--filter=targetId="+proof.IncarnationID+" AND operationType=delete", networkInsertionFormat)
	data, err := client.run(ctx, args, expected.resource.ID+" deletion operation")
	if err != nil {
		return nil, networkMutationError(NetworkFailureUnverified, "network deletion operation", domain.MutationUnknown)
	}
	deletion, err := verifyNetworkDeletion(data, expected, proof.IncarnationID, started, client.clock().UTC())
	if err != nil {
		return nil, err
	}
	// Independently read inventory must prove the original resource and any
	// automatic route absent. An API success alone is not complete cleanup.
	inventories := [][]string{globalArguments(expected.command, "compute", collection, "list", "--filter=id="+proof.IncarnationID, "--format=json(id)")}
	if !firewall {
		inventories = append(inventories, globalArguments(expected.command, "compute", "routes", "list", "--filter=id="+proof.Routes[0].IncarnationID, "--format=json(id)"))
	}
	for _, query := range inventories {
		data, err := client.run(ctx, query, expected.resource.ID+" deletion inventory")
		if err != nil || !emptyNetworkInventory(data) {
			return deletion, networkMutationError(NetworkFailureUnverified, "network deletion inventory", domain.MutationOccurred)
		}
	}
	return deletion, nil
}

func emptyNetworkInventory(data []byte) bool {
	var items []json.RawMessage
	return decodeNetworkProviderJSON(data, &items) == nil && items != nil && len(items) == 0
}

func verifyNetworkDeletion(data []byte, expected expectedNetworkResource, incarnation string, started, completed time.Time) (*NetworkDeletionEvidence, error) {
	var operations []networkInsertionWire
	failure := func() (*NetworkDeletionEvidence, error) {
		return nil, networkMutationError(NetworkFailureUnverified, "network deletion evidence", domain.MutationUnknown)
	}
	if err := decodeNetworkProviderJSON(data, &operations); err != nil || operations == nil || !validNetworkID(incarnation) || started.IsZero() || completed.Before(started) {
		return failure()
	}
	var selected *NetworkDeletionEvidence
	for _, op := range operations {
		// Older completed attempts cannot establish this dispatch's outcome.
		// Unknown or unfinished attempts are not silently ignored.
		if op.TargetID != incarnation || op.OperationType != "delete" ||
			!validNetworkID(op.ID) || !networkNamePattern.MatchString(op.Name) ||
			!computeSelfLinkMatches(op.SelfLink, networkOperationProvider(expected, op.Name)) ||
			!networkDeletionTargetMatches(expected, incarnation, op.TargetLink) || op.InsertTime.IsZero() || op.EndTime.Before(op.InsertTime) {
			return failure()
		}
		if op.InsertTime.Before(started) && op.Status == "DONE" && !op.EndTime.After(started) {
			continue
		}
		if selected != nil || !validNetworkID(op.ID) || !networkNamePattern.MatchString(op.Name) ||
			!computeSelfLinkMatches(op.SelfLink, networkOperationProvider(expected, op.Name)) ||
			op.TargetID != incarnation || !networkDeletionTargetMatches(expected, incarnation, op.TargetLink) ||
			op.OperationType != "delete" || op.Status != "DONE" || op.User != expected.command.account || len(op.Error) != 0 ||
			op.InsertTime.Before(started) || op.EndTime.Before(op.InsertTime) || op.EndTime.After(completed) {
			return failure()
		}
		selected = &NetworkDeletionEvidence{IncarnationID: incarnation, OperationID: op.ID, OperationName: op.Name,
			InsertTime: op.InsertTime.UTC(), EndTime: op.EndTime.UTC()}
	}
	if selected == nil {
		return failure()
	}
	return selected, nil
}

// Compute may return either the canonical name or the exact numeric selector
// used by DELETE. The independently returned targetId is always checked too.
func networkDeletionTargetMatches(expected expectedNetworkResource, incarnation, link string) bool {
	if expected.resource.Kind == bootstrap.ResourceSubnetwork {
		return expected.identityMatches(expected.resource.Name, link) || computeSelfLinkMatches(link, networkProvider(expected.command.project, "regions", expected.command.region, "subnetworks", incarnation))
	}
	collection := "networks"
	if expected.resource.Kind == bootstrap.ResourceFirewall {
		collection = "firewalls"
	}
	return expected.identityMatches(expected.resource.Name, link) || computeSelfLinkMatches(link, networkProvider(expected.command.project, "global", collection, incarnation))
}

func (client *NetworkClient) verifyOriginalNetworkInsertion(ctx context.Context, expected expectedNetworkResource, proof *NetworkCreationEvidence) error {
	// Re-read the authoritative insertion, rather than trusting the exported
	// record fields or a name/label/prefix to confer ownership.
	data, err := client.readOriginalInsertionInventory(ctx, expected, proof.OperationID)
	if err != nil {
		return err
	}
	creationStarted := proof.InsertTime
	if proof.CreationTime.Before(creationStarted) {
		creationStarted = proof.CreationTime
	}
	original, err := verifyNetworkInsertion(data, expected, networkCreationWire{ID: proof.IncarnationID,
		Name: expected.resource.Name, CreationTimestamp: proof.CreationTime}, creationStarted, proof.EndTime)
	if err != nil {
		return networkError(NetworkFailureUnverified, "compensation insertion evidence")
	}
	if original.OperationID != proof.OperationID || original.OperationName != proof.OperationName ||
		!original.InsertTime.Equal(proof.InsertTime) || !original.EndTime.Equal(proof.EndTime) {
		return networkError(NetworkFailureUnverified, "compensation insertion changed")
	}
	return nil
}
