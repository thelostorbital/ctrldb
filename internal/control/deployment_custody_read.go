// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

// A custody read visits the shared network, subnet, disk and resource graph once.
// Successful evidence is reused only within this synchronous traversal. No read
// survives a public JSON call or a checkDirectory boundary: later journal writes,
// dispatch checks and evidence reads must inspect the files again. This is not
// an ownership observation or authorization cache.
//
// Each node still checks its original directory, file identities, bytes and
// predecessor binding under its existing mutex before its result is retained.
// The serialized representation and failure behavior are unchanged.
type deploymentCustodyRead struct {
	resources map[*deploymentNetworkResourceStep][]byte
	disks     map[*deploymentDiskStep][]byte
	subnets   map[*deploymentSubnetStep][]byte
	parents   map[DeploymentPrivateNetworkEvidence][]byte
	networks  map[deploymentNetworkCustodyKey]DeploymentNetworkCreationEvidence
}

type deploymentNetworkCustodyKey struct {
	step  *deploymentNetworkStep
	owner *DeploymentOwnership
}

func newDeploymentCustodyRead() *deploymentCustodyRead {
	return &deploymentCustodyRead{
		resources: make(map[*deploymentNetworkResourceStep][]byte),
		disks:     make(map[*deploymentDiskStep][]byte),
		subnets:   make(map[*deploymentSubnetStep][]byte),
		parents:   make(map[DeploymentPrivateNetworkEvidence][]byte),
		networks:  make(map[deploymentNetworkCustodyKey]DeploymentNetworkCreationEvidence),
	}
}

func (r *deploymentCustodyRead) resource(s *deploymentNetworkResourceStep) []byte {
	if raw, ok := r.resources[s]; ok {
		return raw
	}
	raw := s.custodyJSON(r)
	if len(raw) != 0 {
		r.resources[s] = raw
	}
	return raw
}

func (r *deploymentCustodyRead) disk(s *deploymentDiskStep) []byte {
	if raw, ok := r.disks[s]; ok {
		return raw
	}
	raw := s.custodyJSON(r)
	if len(raw) != 0 {
		r.disks[s] = raw
	}
	return raw
}

func (r *deploymentCustodyRead) subnet(s *deploymentSubnetStep) []byte {
	if raw, ok := r.subnets[s]; ok {
		return raw
	}
	raw := s.custodyJSON(r)
	if len(raw) != 0 {
		r.subnets[s] = raw
	}
	return raw
}

func (r *deploymentCustodyRead) privateNetwork(e DeploymentPrivateNetworkEvidence) []byte {
	if raw, ok := r.parents[e]; ok {
		return raw
	}
	raw := e.custodyJSON(r)
	if len(raw) != 0 {
		r.parents[e] = raw
	}
	return raw
}

func (r *deploymentCustodyRead) network(s *deploymentNetworkStep, owner *DeploymentOwnership) (DeploymentNetworkCreationEvidence, error) {
	key := deploymentNetworkCustodyKey{s, owner}
	if evidence, ok := r.networks[key]; ok {
		return evidence, nil
	}
	evidence, err := s.custodyEvidence(owner)
	if err == nil {
		r.networks[key] = evidence
	}
	return evidence, err
}
