// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// escrowStepPredecessor fixes the only accepted creation order. Each secret is
// granted before the next one is created, so an interruption leaves at most one
// original resource whose grant is incomplete.
var escrowStepPredecessor = map[string]string{
	"escrow-writer":          "host-read-binding",
	"escrow-root":            "escrow-writer",
	"escrow-root-binding":    "escrow-root",
	"escrow-pbm":             "escrow-root-binding",
	"escrow-pbm-binding":     "escrow-pbm",
	"escrow-keyfile":         "escrow-pbm-binding",
	"escrow-keyfile-binding": "escrow-keyfile",
	"escrow-cakey":           "escrow-keyfile-binding",
	"escrow-cakey-binding":   "escrow-cakey",
}

// accessStepPredecessor continues the chain after the final escrow grant:
// the CA secret first, then each profile secret after the previous grant, and
// every grant directly after its own secret. Plan order fixes the profiles.
func accessStepPredecessor(kind string, prior *deploymentNetworkResourceStep) (string, bool) {
	if !strings.HasPrefix(kind, "access-") || prior == nil {
		return "", false
	}
	if secret, ok := strings.CutSuffix(kind, "-binding"); ok {
		return secret, true
	}
	if kind == "access-ca" {
		return "escrow-cakey-binding", true
	}
	previous := prior.request.ResourceID
	if strings.HasPrefix(previous, "access-") && strings.HasSuffix(previous, "-binding") {
		return previous, true
	}
	return "", false
}

func validEscrowStep(r provision.NetworkCreationRequest, prior *deploymentNetworkResourceStep, priorJSON, parentJSON []byte, owner *DeploymentOwnership) (string, bool) {
	want, known := escrowStepPredecessor[r.ResourceID]
	access := strings.HasPrefix(r.ResourceID, "access-")
	if access {
		want, known = accessStepPredecessor(r.ResourceID, prior)
	}
	if !known || prior == nil || prior.owner != owner || prior.request.ResourceID != want || len(priorJSON) == 0 || !bytes.Equal(prior.parentJSON, parentJSON) || r.Region != "" || r.Zone != "" {
		return "", false
	}
	switch {
	case r.ResourceID == "escrow-writer":
		return "DeploymentEscrowWriter", r.Collection == "roles" && slices.Equal(r.DependsOn, []string{"host-identity"}) && slices.Equal(r.IndirectResources, []string{"Google-managed deleted-role metadata"})
	case len(r.ResourceID) > 8 && r.ResourceID[len(r.ResourceID)-8:] == "-binding":
		secret := r.ResourceID[:len(r.ResourceID)-8]
		schema := "DeploymentEscrowBinding"
		if access {
			schema = "DeploymentAccessBinding"
		}
		return schema, r.Collection == "secretIamPolicy" && slices.Equal(r.DependsOn, []string{secret, "escrow-writer", "host-identity"}) && len(r.IndirectResources) == 0
	default:
		schema := "DeploymentEscrowSecret"
		if access {
			schema = "DeploymentAccessSecret"
		}
		return schema, r.Collection == "secrets" && slices.Equal(r.DependsOn, []string{"escrow-writer"}) && slices.Equal(r.IndirectResources, []string{"secret versions added by the original host"})
	}
}

// DeploymentEscrowEvidence retains the original role, secret and grant journals
// in creation order. It proves neither effective access nor recoverability, and
// it never authorizes deletion.
type DeploymentEscrowEvidence struct {
	steps    []*deploymentNetworkResourceStep
	expected int
}

// JSON returns the final grant journal, whose recorded predecessor digests chain
// every earlier escrow record. Empty means custody is incomplete or changed.
func (e DeploymentEscrowEvidence) JSON() []byte {
	if e.expected == 0 || len(e.steps) != e.expected {
		return nil
	}
	return e.steps[len(e.steps)-1].JSON()
}

// CreateDeploymentEscrow creates the reviewed writer role, four empty escrow
// secrets and their direct add-only grants after the original host read
// binding, then the application access secrets and their grants in plan
// order. A failure stops at that step and preserves every original record.
func CreateDeploymentEscrow(ctx context.Context, o DeploymentRouterOptions, reads DeploymentHostAccessEvidence) (DeploymentEscrowEvidence, []byte, error) {
	if reads.step == nil || reads.step.schema != "DeploymentHostReadBinding" || len(reads.JSON()) == 0 {
		return DeploymentEscrowEvidence{}, nil, invalidBootstrapRecord("original completed host read binding required")
	}
	prior := reads.step
	plan, err := o.Approval.ReviewedPlan()
	if err != nil || o.Clock == nil {
		return DeploymentEscrowEvidence{}, nil, invalidBootstrapRecord("reviewed plan unavailable")
	}
	access, err := plan.AccessRequests(o.Clock().UTC())
	if err != nil {
		return DeploymentEscrowEvidence{}, nil, err
	}
	kinds := []string{"escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding"}
	for _, r := range access {
		kinds = append(kinds, r.ResourceID)
	}
	evidence := DeploymentEscrowEvidence{expected: len(kinds)}
	var last []byte
	for _, kind := range kinds {
		step, raw, err := createDeploymentNetworkResource(ctx, o, prior.parent, prior, kind)
		if err != nil {
			return DeploymentEscrowEvidence{}, raw, err
		}
		evidence.steps = append(evidence.steps, step)
		prior, last = step, raw
	}
	return evidence, last, nil
}

var backupStorageCollections = map[string]string{"backup-tag-key": "tagKeys", "backup-tag-home": "tagValues", "backup-tag-dr": "tagValues", "backup": "buckets", "dr-backup": "buckets", "backup-iam": "bucketIamPolicy", "dr-backup-iam": "bucketIamPolicy", "backup-tag-binding": "tagBindings", "dr-backup-tag-binding": "tagBindings", "backup-deny": "denyPolicies", "dr-backup-deny": "denyPolicies"}

// validBackupStorageStep continues the same single linear chain after the
// final escrow grant, in the reviewed order fixed by the plan.
func validBackupStorageStep(r provision.NetworkCreationRequest, prior *deploymentNetworkResourceStep, priorJSON, parentJSON []byte, owner *DeploymentOwnership) (string, bool) {
	i := slices.Index(provision.BackupStorageKinds, r.ResourceID)
	if i < 0 || prior == nil {
		return "", false
	}
	// The chain continues from the final application access grant.
	want := prior.request.ResourceID
	if i > 0 {
		want = provision.BackupStorageKinds[i-1]
	} else if !strings.HasPrefix(want, "access-") || !strings.HasSuffix(want, "-binding") {
		return "", false
	}
	if prior.owner != owner || prior.request.ResourceID != want || len(priorJSON) == 0 || !bytes.Equal(prior.parentJSON, parentJSON) || r.Region != "" || r.Zone != "" || r.Collection != backupStorageCollections[r.ResourceID] {
		return "", false
	}
	return "DeploymentBackupStorage", true
}

// DeploymentBackupStorageEvidence retains the original protected storage
// journals in creation order. It proves neither effective denial, successful
// writes nor recoverability, and never authorizes deletion.
type DeploymentBackupStorageEvidence struct {
	steps []*deploymentNetworkResourceStep
}

func (e DeploymentBackupStorageEvidence) JSON() []byte {
	if len(e.steps) != len(provision.BackupStorageKinds) {
		return nil
	}
	return e.steps[len(e.steps)-1].JSON()
}

// CreateDeploymentBackupStorage creates protected home and DR storage after
// verified escrow. A failure stops at that step and preserves every record.
func CreateDeploymentBackupStorage(ctx context.Context, o DeploymentRouterOptions, escrow DeploymentEscrowEvidence) (DeploymentBackupStorageEvidence, []byte, error) {
	if len(escrow.JSON()) == 0 {
		return DeploymentBackupStorageEvidence{}, nil, invalidBootstrapRecord("original completed escrow required")
	}
	prior := escrow.steps[len(escrow.steps)-1]
	var evidence DeploymentBackupStorageEvidence
	var last []byte
	for _, kind := range provision.BackupStorageKinds {
		step, raw, err := createDeploymentNetworkResource(ctx, o, prior.parent, prior, kind)
		if err != nil {
			return DeploymentBackupStorageEvidence{}, raw, err
		}
		evidence.steps = append(evidence.steps, step)
		prior, last = step, raw
	}
	return evidence, last, nil
}
