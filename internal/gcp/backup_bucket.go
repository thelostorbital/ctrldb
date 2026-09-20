// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

const backupBucketProjection = "json(name,projectNumber,generation,metageneration,timeCreated,updated,location,locationType,storageClass,etag,iamConfiguration,versioning,softDeletePolicy,lifecycle,retentionPolicy,defaultEventBasedHold,hierarchicalNamespace,autoclass,billing,encryption,objectRetention,softDeleteTime,hardDeleteTime)"

type backupBucketUniform struct {
	Enabled    bool   `json:"enabled"`
	LockedTime string `json:"lockedTime"`
}

type backupBucketWire struct {
	Name           string      `json:"name"`
	ProjectNumber  json.Number `json:"projectNumber"`
	Generation     json.Number `json:"generation"`
	Metageneration json.Number `json:"metageneration"`
	TimeCreated    string      `json:"timeCreated"`
	Updated        string      `json:"updated"`
	Location       string      `json:"location"`
	LocationType   string      `json:"locationType"`
	StorageClass   string      `json:"storageClass"`
	Etag           string      `json:"etag"`
	IAM            struct {
		PublicAccessPrevention string               `json:"publicAccessPrevention"`
		Uniform                backupBucketUniform  `json:"uniformBucketLevelAccess"`
		LegacyUniform          *backupBucketUniform `json:"bucketPolicyOnly"`
	} `json:"iamConfiguration"`
	Versioning struct {
		Enabled bool `json:"enabled"`
	} `json:"versioning"`
	SoftDelete struct {
		Seconds       json.Number `json:"retentionDurationSeconds"`
		EffectiveTime string      `json:"effectiveTime"`
	} `json:"softDeletePolicy"`
	Lifecycle struct {
		Rules []struct {
			Action struct {
				Type string `json:"type"`
			} `json:"action"`
			Condition struct {
				IsLive *bool       `json:"isLive"`
				Days   json.Number `json:"daysSinceNoncurrentTime"`
			} `json:"condition"`
		} `json:"rule"`
	} `json:"lifecycle"`
	Retention struct {
		Period        json.Number `json:"retentionPeriod"`
		Locked        bool        `json:"isLocked"`
		EffectiveTime string      `json:"effectiveTime"`
	} `json:"retentionPolicy"`
	DefaultHold  bool `json:"defaultEventBasedHold"`
	Hierarchical struct {
		Enabled bool `json:"enabled"`
	} `json:"hierarchicalNamespace"`
	Autoclass struct {
		Enabled bool `json:"enabled"`
	} `json:"autoclass"`
	Billing struct {
		RequesterPays bool `json:"requesterPays"`
	} `json:"billing"`
	Encryption      struct{} `json:"encryption"`
	ObjectRetention struct{} `json:"objectRetention"`
	SoftDeleteTime  string   `json:"softDeleteTime"`
	HardDeleteTime  string   `json:"hardDeleteTime"`
}

// BackupBucketObservation is a comparison against the original bucket receipt.
// It does not attest IAM, deny activation, successful backup writes or cleanup
// authority. A subsequent mutation must revalidate all required evidence.
type BackupBucketObservation struct {
	Original             control.BucketDescriptor
	Metageneration       int64
	Etag, SettingsSHA256 string
	ObservedAt           time.Time
}

func backupBucketExactKeys(data []byte) bool {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	allowed := strings.Fields("name projectNumber generation metageneration timeCreated updated location locationType storageClass etag iamConfiguration publicAccessPrevention bucketPolicyOnly uniformBucketLevelAccess enabled lockedTime versioning softDeletePolicy retentionDurationSeconds effectiveTime lifecycle rule action type condition isLive daysSinceNoncurrentTime retentionPolicy retentionPeriod isLocked defaultEventBasedHold hierarchicalNamespace autoclass billing requesterPays encryption objectRetention softDeleteTime hardDeleteTime")
	var check func(any, int) bool
	check = func(v any, depth int) bool {
		if depth > 8 || v == nil {
			return false
		}
		switch item := v.(type) {
		case map[string]any:
			for key, child := range item {
				if !slices.Contains(allowed, key) || !check(child, depth+1) {
					return false
				}
			}
		case []any:
			if len(item) > 8 {
				return false
			}
			for _, child := range item {
				if !check(child, depth+1) {
					return false
				}
			}
		}
		return true
	}
	return check(value, 0)
}

func compareBackupBucket(raw []byte, r BackupDenyRequest, original control.BucketDescriptor, now time.Time) (BackupBucketObservation, error) {
	target, err := backupTarget(r)
	if err != nil || now.IsZero() || original.Generation <= 0 || !validStorageProviderTime(original.TimeCreated) || original.Identity != (control.BucketIdentity{Project: r.Configuration.Project(), Name: target.bucket, Location: target.location}) {
		return BackupBucketObservation{}, errBackupDeny
	}
	var wire backupBucketWire
	if len(raw) > 64<<10 || decodeNetworkProviderJSON(raw, &wire) != nil || !backupBucketExactKeys(raw) {
		return BackupBucketObservation{}, errBackupDeny
	}
	generation, err := strconv.ParseInt(string(wire.Generation), 10, 64)
	meta, metaErr := strconv.ParseInt(string(wire.Metageneration), 10, 64)
	created, createdErr := time.Parse(time.RFC3339Nano, wire.TimeCreated)
	updated, updatedErr := time.Parse(time.RFC3339Nano, wire.Updated)
	if err != nil || metaErr != nil || meta <= 0 || strconv.FormatInt(meta, 10) != string(wire.Metageneration) || strconv.FormatInt(generation, 10) != string(wire.Generation) || generation != original.Generation || createdErr != nil || !created.Equal(original.TimeCreated) || updatedErr != nil || updated.Before(created) || updated.After(now) || wire.Name != target.bucket || string(wire.ProjectNumber) != r.ProjectNumber || strings.ToLower(wire.Location) != target.location || wire.LocationType != "region" || wire.StorageClass != "STANDARD" || !iamEtagPattern.MatchString(wire.Etag) {
		return BackupBucketObservation{}, errBackupDeny
	}
	if (wire.IAM.LegacyUniform != nil && *wire.IAM.LegacyUniform != wire.IAM.Uniform) || !wire.IAM.Uniform.Enabled || wire.IAM.PublicAccessPrevention != "enforced" || wire.DefaultHold || wire.Hierarchical.Enabled || wire.Autoclass.Enabled || wire.Billing.RequesterPays || wire.SoftDeleteTime != "" || wire.HardDeleteTime != "" || wire.Retention.Locked || (wire.Retention.Period != "" && wire.Retention.Period != "0") {
		return BackupBucketObservation{}, errBackupDeny
	}
	var manifest struct {
		Spec struct {
			PBM struct {
				Protection  struct{ SoftDeleteDays int64 }
				Replication struct {
					DRVersioning struct{ NoncurrentRetentionDays int64 }
				}
			}
		}
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &manifest) != nil {
		return BackupBucketObservation{}, errBackupDeny
	}
	seconds, err := strconv.ParseInt(string(wire.SoftDelete.Seconds), 10, 64)
	if err != nil || seconds != manifest.Spec.PBM.Protection.SoftDeleteDays*86400 || seconds < 30*86400 {
		return BackupBucketObservation{}, errBackupDeny
	}
	if wire.SoftDelete.EffectiveTime != "" {
		effective, err := time.Parse(time.RFC3339Nano, wire.SoftDelete.EffectiveTime)
		if err != nil || effective.Before(created) || effective.After(now) {
			return BackupBucketObservation{}, errBackupDeny
		}
	}
	if r.Class == BackupDR {
		if !wire.Versioning.Enabled || len(wire.Lifecycle.Rules) != 1 {
			return BackupBucketObservation{}, errBackupDeny
		}
		rule := wire.Lifecycle.Rules[0]
		days, err := strconv.ParseInt(string(rule.Condition.Days), 10, 64)
		if err != nil || days != manifest.Spec.PBM.Replication.DRVersioning.NoncurrentRetentionDays || days < 60 || rule.Action.Type != "Delete" || rule.Condition.IsLive == nil || *rule.Condition.IsLive {
			return BackupBucketObservation{}, errBackupDeny
		}
	} else if len(wire.Lifecycle.Rules) != 0 {
		return BackupBucketObservation{}, errBackupDeny
	}
	canonical, err := json.Marshal(wire)
	if err != nil {
		return BackupBucketObservation{}, errBackupDeny
	}
	return BackupBucketObservation{Original: original, Metageneration: meta, Etag: wire.Etag, SettingsSHA256: backupHash(canonical), ObservedAt: now.UTC()}, nil
}

// ObserveBackupBucket verifies project identity and compares two bounded reads
// against original creation evidence. Full protection discovery must bracket
// the other IAM/tag/probe observations with these same bucket identities.
func (client *ReadClient) ObserveBackupBucket(ctx context.Context, account string, r BackupDenyRequest, original control.BucketDescriptor) (BackupBucketObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return BackupBucketObservation{}, errBackupDeny
	}
	target, err := backupTarget(r)
	if err != nil {
		return BackupBucketObservation{}, err
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupBucketObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: r.Configuration.Project(), region: r.Configuration.Region(), zone: r.Configuration.Zone()})
	if err != nil || common.projectNumber != r.ProjectNumber {
		return BackupBucketObservation{}, errBackupDeny
	}
	var result BackupBucketObservation
	for i := 0; i < 2; i++ {
		raw, err := client.run(ctx, "BackupBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+target.bucket, "--raw", "--format="+backupBucketProjection))
		if err != nil {
			return BackupBucketObservation{}, errBackupDeny
		}
		got, err := compareBackupBucket(raw, r, original, client.clock().UTC())
		if err != nil {
			return BackupBucketObservation{}, err
		}
		got.ObservedAt = started
		if i > 0 && got != result {
			return BackupBucketObservation{}, errBackupDeny
		}
		result = got
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupBucketObservation{}, errBackupDeny
	}
	return result, nil
}
