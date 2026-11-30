// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

const networkCreationFormat = "--format=json(id,name,selfLink,creationTimestamp)"
const networkInsertionFormat = "--format=json(id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error)"

// NetworkCreationEvidence binds the returned incarnation to an independently
// observed, completed insertion inside this dispatch's time window. A later
// same-name observation cannot replace this identity in the creation record.
type NetworkCreationEvidence struct {
	IncarnationID string
	CreationTime  time.Time
	OperationID   string
	OperationName string
	InsertTime    time.Time
	EndTime       time.Time
	Routes        []NetworkRouteEvidence
}

type networkCreationWire struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	SelfLink          string    `json:"selfLink"`
	CreationTimestamp time.Time `json:"creationTimestamp"`
}

type networkInsertionWire struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	SelfLink      string          `json:"selfLink"`
	TargetID      string          `json:"targetId"`
	TargetLink    string          `json:"targetLink"`
	OperationType string          `json:"operationType"`
	Status        string          `json:"status"`
	User          string          `json:"user"`
	InsertTime    time.Time       `json:"insertTime"`
	EndTime       time.Time       `json:"endTime"`
	Error         json.RawMessage `json:"error"`
}

func (client *NetworkClient) createNetworkResource(ctx context.Context, expected expectedNetworkResource, authorizeMutation func() error) (*NetworkCreationEvidence, error) {
	// Prove permission to obtain the required post-create evidence before any
	// mutation. Refuse an in-flight operation on this name or an existing route.
	source := expected.resource.ID + " creation evidence preflight"
	data, err := client.readCreationPendingOperations(ctx, expected, source)
	if err != nil {
		return nil, err
	}
	if !emptyNetworkInventory(data) {
		return nil, networkError(NetworkFailureUnverified, source)
	}
	if expected.resource.Kind == bootstrap.ResourceNetwork {
		data, err := client.readNetworkRouteInventory(ctx, expected, source, source)
		if err != nil {
			return nil, err
		}
		if !emptyNetworkInventory(data) {
			return nil, networkError(NetworkFailureUnverified, source)
		}
	}
	var subnetBaseline []networkRouteWire
	if expected.resource.Kind == bootstrap.ResourceSubnetwork {
		var err error
		subnetBaseline, err = client.subnetRouteBaseline(ctx, expected)
		if err != nil {
			return nil, err
		}
	}
	if err := authorizeMutation(); err != nil {
		return nil, err
	}
	started := client.clock().UTC()
	// The transport is selected before dispatch. A configured identity uses the
	// official client, which waits for the insertion as the command did.
	var stdout []byte
	if client.googleIdentity != nil {
		stdout, err = client.googleNetworkMutate(ctx, googleNetworkInsert, expected, "")
	} else {
		var result runner.Result
		result, err = client.boundary.Run(ctx, runner.Request{
			Executable: client.executable, Arguments: expected.createArguments(),
			Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
			Timeout:     client.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit,
		})
		if err == nil && result.ExitCode != 0 {
			err = errGoogleNetworkMutation
		}
		stdout = result.Stdout
	}
	// gcloud emits a creation notice on stderr even with --verbosity=error.
	// Never parse or expose that text; only bounded structured stdout and the
	// independently verified operation establish creation. Failed dispatches
	// remain ambiguous and are never retried here.
	if err != nil {
		return nil, networkMutationError(NetworkFailureProcess, expected.resource.ID+" create", domain.MutationUnknown)
	}
	var created []networkCreationWire
	if err := decodeNetworkProviderJSON(stdout, &created); err != nil || len(created) != 1 {
		return nil, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" creation response", domain.MutationUnknown)
	}
	item := created[0]
	if !validNetworkID(item.ID) || !expected.identityMatches(item.Name, item.SelfLink) || item.CreationTimestamp.Before(started) || item.CreationTimestamp.After(client.clock().UTC()) {
		return nil, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" creation identity", domain.MutationUnknown)
	}
	data, err = client.readCreationInsertionOperations(ctx, expected, item.ID, expected.resource.ID+" insertion")
	if err != nil {
		return nil, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" insertion observation", domain.MutationUnknown)
	}
	proof, err := verifyNetworkInsertion(data, expected, item, started, client.clock().UTC())
	if err != nil {
		return nil, err
	}
	if expected.resource.Kind == bootstrap.ResourceFirewall || expected.resource.Kind == bootstrap.ResourceRouter {
		return proof, nil
	}
	if expected.resource.Kind == bootstrap.ResourceSubnetwork {
		routes, err := client.observeCreatedSubnetRoutes(ctx, expected, *proof, subnetBaseline)
		proof.Routes = routes
		if err != nil {
			return proof, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" automatic subnet route", domain.MutationOccurred)
		}
		return proof, nil
	}
	routes, err := client.observeCreatedNetworkRoutes(ctx, expected, *proof)
	if err != nil {
		return proof, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" automatic routes", domain.MutationOccurred)
	}
	proof.Routes = routes
	return proof, nil
}

func verifyNetworkInsertion(data []byte, expected expectedNetworkResource, item networkCreationWire, started, completed time.Time) (*NetworkCreationEvidence, error) {
	var operations []networkInsertionWire
	if err := decodeNetworkProviderJSON(data, &operations); err != nil || len(operations) != 1 {
		return nil, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" insertion evidence", domain.MutationUnknown)
	}
	op := operations[0]
	if !validNetworkID(op.ID) || !networkNamePattern.MatchString(op.Name) ||
		!computeSelfLinkMatches(op.SelfLink, networkOperationProvider(expected, op.Name)) ||
		op.TargetID != item.ID || !expected.identityMatches(item.Name, op.TargetLink) ||
		op.OperationType != "insert" || op.Status != "DONE" || op.User != expected.command.account || len(op.Error) != 0 ||
		op.InsertTime.Before(started) || op.EndTime.Before(op.InsertTime) || op.EndTime.After(completed) ||
		item.CreationTimestamp.Before(started) || item.CreationTimestamp.After(op.EndTime) {
		return nil, networkMutationError(NetworkFailureUnverified, expected.resource.ID+" insertion identity", domain.MutationUnknown)
	}
	return &NetworkCreationEvidence{IncarnationID: item.ID, CreationTime: item.CreationTimestamp.UTC(),
		OperationID: op.ID, OperationName: op.Name, InsertTime: op.InsertTime.UTC(), EndTime: op.EndTime.UTC()}, nil
}

func networkOperationScope(expected expectedNetworkResource) string {
	if expected.resource.Kind == bootstrap.ResourceSubnetwork || expected.resource.Kind == bootstrap.ResourceRouter {
		return "--regions=" + expected.command.region
	}
	return "--global"
}

func networkOperationProvider(expected expectedNetworkResource, name string) string {
	if expected.resource.Kind == bootstrap.ResourceSubnetwork || expected.resource.Kind == bootstrap.ResourceRouter {
		return networkProvider(expected.command.project, "regions", expected.command.region, "operations", name)
	}
	return networkProvider(expected.command.project, "global", "operations", name)
}

func (client *NetworkClient) readCreationPendingOperations(ctx context.Context, expected expectedNetworkResource, source string) ([]byte, error) {
	return client.readCreationOperationInventory(ctx, expected, source, "")
}

func (client *NetworkClient) readCreationInsertionOperations(ctx context.Context, expected expectedNetworkResource, id, source string) ([]byte, error) {
	if !validNetworkID(id) {
		return nil, networkError(NetworkFailureUnverified, source)
	}
	return client.readCreationOperationInventory(ctx, expected, source, id)
}

func (client *NetworkClient) readCreationOperationInventory(ctx context.Context, expected expectedNetworkResource, source, insertionID string) ([]byte, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		if insertionID != "" {
			return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=targetId="+insertionID+" AND operationType=insert", networkInsertionFormat), source)
		}
		return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=targetLink=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID+" AND status!=DONE", "--format=json(id,status)"), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	scope := googleOperationScope{kind: "global"}
	if expected.resource.Kind == bootstrap.ResourceSubnetwork || expected.resource.Kind == bootstrap.ResourceRouter {
		scope = googleOperationScope{kind: "regions", location: expected.command.region}
	}
	var raw []byte
	if insertionID == "" {
		raw, err = client.googleIdentity.targetPendingOperations(bounded, target, scope, expected.resource.ProviderID)
	} else {
		raw, err = client.googleIdentity.insertionOperations(bounded, target, scope, expected.resource.ProviderID, insertionID)
	}
	if err != nil {
		var process *googleTargetPendingProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureUnverified, source)
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
