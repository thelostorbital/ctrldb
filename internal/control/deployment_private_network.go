// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type deploymentPrivateNetworkProvider interface {
	deploymentNetworkProvider
	deploymentSubnetProvider
}

// DeploymentPrivateNetworkOptions connects the existing parent/child controllers
// to one live owner. The provider must independently admit each exact request.
type DeploymentPrivateNetworkOptions struct {
	Owner     *DeploymentOwnership
	Approval  DeploymentApproval
	Provider  deploymentPrivateNetworkProvider
	Directory StateDirectory
	Clock     func() time.Time
}

// DeploymentPrivateNetworkEvidence retains the original completed controllers.
// It covers only the network and primary subnet, not firewalls or egress.
// Saved JSON cannot recreate this handle or grant cleanup authority.
type DeploymentPrivateNetworkEvidence struct {
	owner   *DeploymentOwnership
	network *deploymentNetworkStep
	subnet  *deploymentSubnetStep
}

func (e DeploymentPrivateNetworkEvidence) JSON() []byte {
	if e.owner == nil || e.network == nil || e.subnet == nil {
		return nil
	}
	e.subnet.mu.Lock()
	defer e.subnet.mu.Unlock()
	parent, err := e.network.creationEvidence(e.owner)
	if err != nil || e.subnet.checkDirectory() != nil || len(e.subnet.records) != 4 {
		return nil
	}
	parts := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(e.subnet.directory.path, "deployment-subnet-"+e.subnet.scope.OperationID+"-subnet."+kind+".json")
		record, ok := e.subnet.records[path]
		if !ok {
			return nil
		}
		parts = append(parts, bytes.Clone(record.data))
	}
	raw, err := json.Marshal(struct {
		Schema                                          string
		Scope                                           DeploymentOwnershipScope
		Network, Intent, Result, Verification, Verified json.RawMessage
	}{"DeploymentPrivateNetworkEvidenceV1", e.subnet.scope, parent.JSON(), parts[0], parts[1], parts[2], parts[3]})
	if err != nil || len(raw) > 4<<20 {
		return nil
	}
	return raw
}

// CreateDeploymentPrivateNetwork creates the approved network followed by its
// primary subnet, preserving the same original parent controller. It returns
// original provider bytes on failure for investigation, never automatic retry.
func CreateDeploymentPrivateNetwork(ctx context.Context, o DeploymentPrivateNetworkOptions) (DeploymentPrivateNetworkEvidence, []byte, error) {
	fail := func(raw []byte, err error) (DeploymentPrivateNetworkEvidence, []byte, error) {
		return DeploymentPrivateNetworkEvidence{}, bytes.Clone(raw), err
	}
	if o.Owner == nil || o.Clock == nil || o.Provider == nil || ctx == nil || ctx.Err() != nil || !o.Approval.ValidAt(o.Clock().UTC()) {
		return fail(nil, invalidBootstrapRecord("private network admission unavailable"))
	}
	o.Owner.mu.Lock()
	matched := !o.Owner.lost && o.Owner.scope == o.Approval.Scope()
	o.Owner.mu.Unlock()
	if !matched {
		return fail(nil, invalidBootstrapRecord("private network ownership scope"))
	}
	plan, err := provision.Parse(o.Approval.PlanJSON())
	if err != nil {
		return fail(nil, err)
	}
	requests, err := plan.NetworkRequests(o.Clock().UTC())
	if err != nil {
		return fail(nil, err)
	}
	var networkRequest, subnetRequest provision.NetworkCreationRequest
	for _, request := range requests {
		switch request.ResourceID {
		case "network":
			networkRequest = request
		case "subnet":
			subnetRequest = request
		}
	}
	if subnetRequest.ResourceID != "subnet" || subnetRequest.Project != o.Approval.Scope().Project {
		return fail(nil, invalidBootstrapRecord("approved primary subnet missing"))
	}
	network, err := newDeploymentNetworkStep(o.Owner, networkRequest, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail(nil, err)
	}
	raw, err := network.Execute(ctx)
	if err != nil {
		return fail(raw, err)
	}
	subnet, err := newDeploymentSubnetStep(o.Owner, network, subnetRequest, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail(raw, err)
	}
	raw, err = subnet.Execute(ctx)
	if err != nil {
		return fail(raw, err)
	}
	evidence := DeploymentPrivateNetworkEvidence{o.Owner, network, subnet}
	if len(evidence.JSON()) == 0 {
		return fail(raw, invalidBootstrapRecord("private network completion records changed"))
	}
	return evidence, bytes.Clone(raw), nil
}
