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
// It covers the network and both private subnets, not firewalls or egress.
// Saved JSON cannot recreate this handle or grant cleanup authority.
type DeploymentPrivateNetworkEvidence struct {
	owner   *DeploymentOwnership
	network *deploymentNetworkStep
	subnet  *deploymentSubnetStep
	restore *deploymentSubnetStep
}

func (s *deploymentSubnetStep) custodyJSON(read *deploymentCustodyRead) []byte {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.consumed || s.checkDirectoryRead(read) != nil || len(s.records) != 4 {
		return nil
	}
	parts := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(s.directory.path, "deployment-subnet-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		record, ok := s.records[path]
		if !ok {
			return nil
		}
		parts = append(parts, bytes.Clone(record.data))
	}
	raw, err := json.Marshal(struct {
		Schema                                 string
		Scope                                  DeploymentOwnershipScope
		Intent, Result, Verification, Verified json.RawMessage
	}{"DeploymentSubnetCreationEvidenceV1", s.scope, parts[0], parts[1], parts[2], parts[3]})
	if err != nil {
		return nil
	}
	return raw
}

func (e DeploymentPrivateNetworkEvidence) JSON() []byte {
	return newDeploymentCustodyRead().privateNetwork(e)
}

func (e DeploymentPrivateNetworkEvidence) custodyJSON(read *deploymentCustodyRead) []byte {
	if e.owner == nil || e.network == nil || e.subnet == nil || e.restore == nil {
		return nil
	}
	parent, err := read.network(e.network, e.owner)
	primary, restore := read.subnet(e.subnet), read.subnet(e.restore)
	if err != nil || len(primary) == 0 || len(restore) == 0 {
		return nil
	}
	raw, err := json.Marshal(struct {
		Schema                         string
		Scope                          DeploymentOwnershipScope
		Network, Subnet, RestoreSubnet json.RawMessage
	}{"DeploymentPrivateNetworkEvidenceV1", e.subnet.scope, parent.JSON(), primary, restore})
	if err != nil || len(raw) > 6<<20 {
		return nil
	}
	return raw
}

// CreateDeploymentPrivateNetwork creates the approved network followed by its
// primary and restore subnets, preserving the same original parent controller. It returns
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
	var networkRequest, subnetRequest, restoreRequest provision.NetworkCreationRequest
	for _, request := range requests {
		switch request.ResourceID {
		case "network":
			networkRequest = request
		case "subnet":
			subnetRequest = request
		case "restore-subnet":
			restoreRequest = request
		}
	}
	if subnetRequest.ResourceID != "subnet" || subnetRequest.Project != o.Approval.Scope().Project || restoreRequest.ResourceID != "restore-subnet" || restoreRequest.Project != o.Approval.Scope().Project {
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
	restore, err := newDeploymentSubnetStep(o.Owner, network, restoreRequest, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail(raw, err)
	}
	// The same original primary controller remains a checked dependency for
	// every restore-subnet journal write and before its provider dispatch.
	restore.prior = subnet
	raw, err = restore.Execute(ctx)
	if err != nil {
		return fail(raw, err)
	}
	evidence := DeploymentPrivateNetworkEvidence{o.Owner, network, subnet, restore}
	if len(evidence.JSON()) == 0 {
		return fail(raw, invalidBootstrapRecord("private network completion records changed"))
	}
	return evidence, bytes.Clone(raw), nil
}
