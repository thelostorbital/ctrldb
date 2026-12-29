// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestHostMetricsStepsFollowOnlyProtectedStorage(t *testing.T) {
	owner, other := &DeploymentOwnership{}, &DeploymentOwnership{}
	parent := []byte(`{"parent":1}`)
	step := func(id string) *deploymentNetworkResourceStep {
		return &deploymentNetworkResourceStep{owner: owner, parentJSON: parent, request: provision.NetworkCreationRequest{ResourceID: id}}
	}
	request := func(id, collection string) provision.NetworkCreationRequest {
		return provision.NetworkCreationRequest{ResourceID: id, Collection: collection}
	}
	if schema, ok := validHostMetricsStep(request("host-metrics-role", "roles"), step("dr-backup-deny"), []byte("{}"), parent, owner); !ok || schema != "DeploymentHostMetricsRole" {
		t.Fatal("role after protected storage refused")
	}
	if schema, ok := validHostMetricsStep(request("host-metrics-binding", "projectIamPolicy"), step("host-metrics-role"), []byte("{}"), parent, owner); !ok || schema != "DeploymentHostMetricsBinding" {
		t.Fatal("binding after role refused")
	}
	for name, c := range map[string]struct {
		r     provision.NetworkCreationRequest
		prior *deploymentNetworkResourceStep
		json  []byte
		par   []byte
		owner *DeploymentOwnership
	}{
		"role before storage":   {request("host-metrics-role", "roles"), step("backup-deny"), []byte("{}"), parent, owner},
		"binding before role":   {request("host-metrics-binding", "projectIamPolicy"), step("dr-backup-deny"), []byte("{}"), parent, owner},
		"wrong collection":      {request("host-metrics-role", "projectIamPolicy"), step("dr-backup-deny"), []byte("{}"), parent, owner},
		"foreign owner":         {request("host-metrics-role", "roles"), step("dr-backup-deny"), []byte("{}"), parent, other},
		"changed parent":        {request("host-metrics-role", "roles"), step("dr-backup-deny"), []byte("{}"), []byte(`{"parent":2}`), owner},
		"missing prior journal": {request("host-metrics-role", "roles"), step("dr-backup-deny"), nil, parent, owner},
		"no prior":              {request("host-metrics-role", "roles"), nil, []byte("{}"), parent, owner},
	} {
		if _, ok := validHostMetricsStep(c.r, c.prior, c.json, c.par, c.owner); ok {
			t.Fatal("unordered metrics step admitted", name)
		}
	}
	if _, _, err := CreateDeploymentHostMetrics(context.Background(), DeploymentRouterOptions{}, DeploymentBackupStorageEvidence{}); err == nil {
		t.Fatal("metrics grant without protected storage")
	}
}
