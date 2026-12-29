// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// AuditBucketCreationRequest keeps the initial insert separate from the later
// irreversible retention step. Both are reviewed; neither authorizes execution.
// Disabling soft delete on this new bucket avoids an implicit cleanup tail.
// https://docs.cloud.google.com/storage/docs/json_api/v1/buckets
// The existing control bucket profile retains its required 30-day soft delete.
type AuditBucketCreationRequest struct {
	ResourceID              string               `json:"resourceId"`
	Project                 string               `json:"project"`
	Location                string               `json:"location"`
	Body                    json.RawMessage      `json:"body"`
	RetentionAfterOwnership AuditRetentionReview `json:"retentionAfterOwnership"`
}

type AuditRetentionReview struct {
	RetentionSeconds int64 `json:"retentionSeconds"`
	Lock             bool  `json:"lock"`
	ArchiveAfterDays int   `json:"archiveAfterDays"`
	DeleteLifecycle  bool  `json:"deleteLifecycle"`
}

func renderAuditBucketRequest(c config.ProvisioningConfiguration, resources []Resource, account, inventory string, created time.Time) (AuditBucketCreationRequest, error) {
	target, body, err := renderInitialBucketRequest(c, resources, account, inventory, created, "audit", "0")
	if err != nil {
		return AuditBucketCreationRequest{}, err
	}
	return AuditBucketCreationRequest{ResourceID: "audit", Project: target.Project, Location: target.Location, Body: body, RetentionAfterOwnership: AuditRetentionReview{RetentionSeconds: 365 * 24 * 60 * 60, Lock: true, ArchiveAfterDays: 365}}, nil
}

// AuditBucketRequest returns saved settings only. Older plans remain readable
// but must be regenerated before audit creation or retention may be admitted.
func (p Plan) AuditBucketRequest(at time.Time) (AuditBucketCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return AuditBucketCreationRequest{}, rejected("audit bucket review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || w.AuditBucketRequest == nil {
		return AuditBucketCreationRequest{}, rejected("saved audit bucket request missing")
	}
	return *w.AuditBucketRequest, nil
}
