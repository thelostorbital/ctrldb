// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// ControlBucketCreationRequest fixes the initial mutable-control profile in
// the reviewed plan. It is not creation permission, custody or cleanup proof.
// Versioning is enabled in the insert; no retention lock or lifecycle is added.
type ControlBucketCreationRequest struct {
	ResourceID string          `json:"resourceId"`
	Project    string          `json:"project"`
	Location   string          `json:"location"`
	Body       json.RawMessage `json:"body"`
}
type controlBucketInsertBody struct {
	Name             string            `json:"name"`
	Location         string            `json:"location"`
	StorageClass     string            `json:"storageClass"`
	Labels           map[string]string `json:"labels"`
	IAMConfiguration struct {
		UniformBucketLevelAccess struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
		PublicAccessPrevention string `json:"publicAccessPrevention"`
	} `json:"iamConfiguration"`
	Versioning struct {
		Enabled bool `json:"enabled"`
	} `json:"versioning"`
	SoftDeletePolicy struct {
		RetentionDurationSeconds string `json:"retentionDurationSeconds"`
	} `json:"softDeletePolicy"`
}

func renderControlBucketRequest(c config.ProvisioningConfiguration, resources []Resource, account, inventory string, created time.Time) (ControlBucketCreationRequest, error) {
	target, body, err := renderInitialBucketRequest(c, resources, account, inventory, created, "control", "2592000")
	if err != nil {
		return ControlBucketCreationRequest{}, err
	}
	return ControlBucketCreationRequest{ResourceID: "control", Project: target.Project, Location: target.Location, Body: body}, nil
}

func renderInitialBucketRequest(c config.ProvisioningConfiguration, resources []Resource, account, inventory string, created time.Time, resourceID, softDeleteSeconds string) (Resource, []byte, error) {
	var target Resource
	for _, r := range resources {
		if r.ID == resourceID {
			if target.ID != "" {
				return Resource{}, nil, rejected("duplicate reviewed bucket")
			}
			target = r
		}
	}
	if target.Kind != observation.ResourceBucket || target.Project != c.Project() || target.Location != c.Region() || target.Name == "" {
		return Resource{}, nil, rejected("reviewed bucket target")
	}
	labels, err := config.ExpectedLabels(c.Environment(), c.Manifest().Identity().Metadata.Class)
	if err != nil {
		return Resource{}, nil, err
	}
	context, err := json.Marshal(struct {
		Manifest, Account, Inventory string
		Created                      time.Time
	}{c.Revision(), account, inventory, created})
	if err != nil {
		return Resource{}, nil, err
	}
	sum := sha256.Sum256(context)
	// Correlation only: the label is not exclusivity, custody or delete authority.
	labels["ctrldb-review"] = hex.EncodeToString(sum[:20])
	b := controlBucketInsertBody{Name: target.Name, Location: target.Location, StorageClass: "STANDARD", Labels: labels}
	b.IAMConfiguration.UniformBucketLevelAccess.Enabled = true
	b.IAMConfiguration.PublicAccessPrevention = "enforced"
	b.Versioning.Enabled = true
	b.SoftDeletePolicy.RetentionDurationSeconds = softDeleteSeconds
	body, err := json.Marshal(b)
	if err != nil {
		return Resource{}, nil, err
	}
	return target, body, nil
}

// ControlBucketRequest never synthesizes unreviewed settings for an older plan.
func (p Plan) ControlBucketRequest(at time.Time) (ControlBucketCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return ControlBucketCreationRequest{}, rejected("control bucket review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || w.ControlBucketRequest == nil {
		return ControlBucketCreationRequest{}, rejected("saved control bucket request missing")
	}
	return *w.ControlBucketRequest, nil
}
