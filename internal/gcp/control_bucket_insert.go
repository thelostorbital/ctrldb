// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
)

//go:embed control_bucket_insert.py
var controlBucketInsertProgram string
var errControlBucketInsert = errors.New("control bucket insertion outcome unknown; preserve original intent and investigate before retrying")

// Private transport only. The caller must bind the exact saved request to
// approval, audit ownership, fresh permission/absence and durable intent first.
// GCS insertion has no request UUID precondition; an ambiguous attempt must
// never be repeated or recovered by adopting a same-name bucket.
type sdkControlBucketInsertTarget struct {
	Account string          `json:"account"`
	Project string          `json:"project"`
	Body    json.RawMessage `json:"body"`
}

type provisionedControlBucketBody struct {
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

var controlBucketReviewLabel = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (t sdkControlBucketInsertTarget) valid() bool { return t.validSoftDelete("2592000") }

// Only the two separately reviewed initial profiles may use this transport.
func (t sdkControlBucketInsertTarget) validSoftDelete(seconds string) bool {
	if seconds != "0" && seconds != "2592000" {
		return false
	}
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || len(t.Body) > 16<<10 {
		return false
	}
	var b provisionedControlBucketBody
	if decodeProviderJSON(t.Body, &b, false) != nil {
		return false
	}
	canonical, err := json.Marshal(b)
	if err != nil || !bytes.Equal(canonical, t.Body) || !storageBucketNamePattern.MatchString(b.Name) || !runRegionPattern.MatchString(b.Location) || b.StorageClass != "STANDARD" || !b.IAMConfiguration.UniformBucketLevelAccess.Enabled || b.IAMConfiguration.PublicAccessPrevention != "enforced" || !b.Versioning.Enabled || b.SoftDeletePolicy.RetentionDurationSeconds != seconds || b.Labels["managed-by"] != "ctrldb" || !networkNamePattern.MatchString(b.Labels["environment"]) || !controlBucketReviewLabel.MatchString(b.Labels["ctrldb-review"]) {
		return false
	}
	if len(b.Labels) == 3 {
		return true
	}
	return len(b.Labels) == 4 && b.Labels["environment"] == "disposable" && b.Labels["purpose"] == "test"
}
