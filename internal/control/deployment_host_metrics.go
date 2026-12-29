// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// validHostMetricsStep continues the single linear chain after the final
// protected-storage deny policy: role, then its one project binding.
func validHostMetricsStep(r provision.NetworkCreationRequest, prior *deploymentNetworkResourceStep, priorJSON, parentJSON []byte, owner *DeploymentOwnership) (string, bool) {
	want, collection, schema := "dr-backup-deny", "roles", "DeploymentHostMetricsRole"
	if r.ResourceID == "host-metrics-binding" {
		want, collection, schema = "host-metrics-role", "projectIamPolicy", "DeploymentHostMetricsBinding"
	}
	if prior == nil || prior.owner != owner || prior.request.ResourceID != want || len(priorJSON) == 0 || !bytes.Equal(prior.parentJSON, parentJSON) || r.Region != "" || r.Zone != "" || r.Collection != collection {
		return "", false
	}
	return schema, true
}

// DeploymentHostMetricsEvidence retains the original metric-writer role and
// binding journals. It proves no metric delivery and authorizes no deletion.
type DeploymentHostMetricsEvidence struct {
	steps []*deploymentNetworkResourceStep
}

func (e DeploymentHostMetricsEvidence) JSON() []byte {
	if len(e.steps) != 2 {
		return nil
	}
	return e.steps[1].JSON()
}

// CreateDeploymentHostMetrics grants the host identity only metric writes,
// after protected storage completed under the same continuous owner.
func CreateDeploymentHostMetrics(ctx context.Context, o DeploymentRouterOptions, backup DeploymentBackupStorageEvidence) (DeploymentHostMetricsEvidence, []byte, error) {
	if len(backup.JSON()) == 0 {
		return DeploymentHostMetricsEvidence{}, nil, invalidBootstrapRecord("original completed protected storage required")
	}
	prior := backup.steps[len(backup.steps)-1]
	var evidence DeploymentHostMetricsEvidence
	var last []byte
	for _, kind := range []string{"host-metrics-role", "host-metrics-binding"} {
		step, raw, err := createDeploymentNetworkResource(ctx, o, prior.parent, prior, kind)
		if err != nil {
			return DeploymentHostMetricsEvidence{}, raw, err
		}
		evidence.steps = append(evidence.steps, step)
		prior, last = step, raw
	}
	return evidence, last, nil
}
