// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// BackupStorageKinds fixes the only creation order. Bucket IAM is replaced
// before tag attachment, and deny policies come last because they forbid later
// bucket, IAM and tag-binding changes for every principal.
var BackupStorageKinds = []string{"backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup", "dr-backup", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding", "backup-deny", "dr-backup-deny"}

// BackupTagBody is the reviewed part of a tag key or value. The provider binds
// a value's parent to the original key creation, never to a matching name.
type BackupTagBody struct {
	ShortName   string `json:"shortName"`
	Description string `json:"description"`
}

// BackupBucketBody is the exact storage insert body for one protected bucket.
type BackupBucketBody struct {
	Name             string            `json:"name"`
	Location         string            `json:"location"`
	StorageClass     string            `json:"storageClass"`
	Labels           map[string]string `json:"labels"`
	IAMConfiguration struct {
		PublicAccessPrevention   string `json:"publicAccessPrevention"`
		UniformBucketLevelAccess struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
	} `json:"iamConfiguration"`
	Versioning struct {
		Enabled bool `json:"enabled"`
	} `json:"versioning"`
	SoftDeletePolicy struct {
		RetentionDurationSeconds string `json:"retentionDurationSeconds"`
	} `json:"softDeletePolicy"`
	Lifecycle *BackupBucketLifecycle `json:"lifecycle,omitempty"`
}
type BackupBucketLifecycle struct {
	Rule []BackupLifecycleRule `json:"rule"`
}
type BackupLifecycleRule struct {
	Action struct {
		Type string `json:"type"`
	} `json:"action"`
	Condition struct {
		IsLive                  bool  `json:"isLive"`
		DaysSinceNoncurrentTime int64 `json:"daysSinceNoncurrentTime"`
	} `json:"condition"`
}

// BackupBucketIAMBody is the complete direct policy; it replaces the bucket's
// default convenience bindings rather than merging with them.
type BackupBucketIAMBody struct {
	Bucket   string             `json:"bucket"`
	Bindings []BackupIAMBinding `json:"bindings"`
}
type BackupIAMBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

// BackupTagBindingBody names the bucket and value class; the provider resolves
// the value ID from original creation evidence.
type BackupTagBindingBody struct {
	Parent   string `json:"parent"`
	Location string `json:"location"`
	Class    string `json:"class"`
}

// BackupDenyBody fixes the policy ID and class. Its rules are rendered from the
// original tag and writer identities by the reviewed deny template.
type BackupDenyBody struct {
	PolicyID string `json:"policyId"`
	Class    string `json:"class"`
	Bucket   string `json:"bucket"`
}

type backupStorageManifest struct {
	Spec struct {
		PBM struct {
			Bucket     string `json:"bucket"`
			Protection struct {
				Viewers        []string `json:"viewers"`
				SoftDeleteDays int64    `json:"softDeleteDays"`
				DenyPolicy     struct {
					Enabled         bool   `json:"enabled"`
					TagKey          string `json:"tagKey"`
					TemplateVersion string `json:"templateVersion"`
				} `json:"denyPolicy"`
			} `json:"protection"`
			Replication struct {
				Mode                   string   `json:"mode"`
				Regions                []string `json:"regions"`
				DRBucket               string   `json:"drBucket"`
				TransferServiceAccount string   `json:"transferServiceAccount"`
				Schedule               string   `json:"schedule"`
				DRVersioning           struct {
					Enabled                 bool  `json:"enabled"`
					NoncurrentRetentionDays int64 `json:"noncurrentRetentionDays"`
				} `json:"drVersioning"`
			} `json:"replication"`
		} `json:"pbm"`
	} `json:"spec"`
}

func renderBackupStorageRequests(c config.ProvisioningConfiguration, marker string) ([]ResourceCreationRequest, error) {
	invalid := rejected("protected backup storage configuration unsupported")
	var m backupStorageManifest
	if c.Revision() == "" || marker == "" || json.Unmarshal(c.Manifest().JSON(), &m) != nil {
		return nil, invalid
	}
	p := m.Spec.PBM
	r := p.Replication
	if !p.Protection.DenyPolicy.Enabled || p.Protection.DenyPolicy.TemplateVersion != "permanent-v1" || p.Protection.DenyPolicy.TagKey == "" || p.Protection.SoftDeleteDays < 30 || r.Mode != "transfer-copy" || len(r.Regions) != 1 || r.Regions[0] == c.Region() || r.DRBucket == "" || r.DRBucket == p.Bucket || p.Bucket == "" || !r.DRVersioning.Enabled || r.DRVersioning.NoncurrentRetentionDays < 60 || r.TransferServiceAccount == "" || r.TransferServiceAccount == c.HostServiceAccount() || !wholeHours(r.Schedule) {
		return nil, invalid
	}
	host, transfer := "serviceAccount:"+c.HostServiceAccount(), "serviceAccount:"+r.TransferServiceAccount
	viewers := slices.Clone(p.Protection.Viewers)
	slices.Sort(viewers)
	if slices.Contains(viewers, host) || slices.Contains(viewers, transfer) || len(slices.Compact(slices.Clone(viewers))) != len(viewers) {
		return nil, invalid
	}
	labels := map[string]string{"managed-by": "ctrldb", "environment": c.Environment(), "purpose": "backup"}
	bucket := func(name, location string, dr bool) BackupBucketBody {
		var b BackupBucketBody
		b.Name, b.Location, b.StorageClass, b.Labels = name, location, "STANDARD", labels
		b.IAMConfiguration.PublicAccessPrevention = "enforced"
		b.IAMConfiguration.UniformBucketLevelAccess.Enabled = true
		b.SoftDeletePolicy.RetentionDurationSeconds = jsonInt(p.Protection.SoftDeleteDays * 86400)
		if dr {
			b.Versioning.Enabled = true
			var rule BackupLifecycleRule
			rule.Action.Type = "Delete"
			rule.Condition.DaysSinceNoncurrentTime = r.DRVersioning.NoncurrentRetentionDays
			b.Lifecycle = &BackupBucketLifecycle{Rule: []BackupLifecycleRule{rule}}
		}
		return b
	}
	homeViewers := slices.Clone(viewers)
	homeViewers = append(homeViewers, transfer)
	slices.Sort(homeViewers)
	// Removing the project convenience bindings also removes the operator's
	// bucket metadata read (storage.buckets.get), which every later
	// verification needs (live attempt 106). Viewers therefore also read the
	// bucket's metadata; the principal set stays the manifest's.
	iam := func(name, writer string, readers []string) BackupBucketIAMBody {
		metadata := append([]string{transfer}, readers...)
		slices.Sort(metadata)
		body := BackupBucketIAMBody{Bucket: name, Bindings: []BackupIAMBinding{{Role: "roles/storage.legacyBucketReader", Members: slices.Compact(metadata)}, {Role: "roles/storage.objectUser", Members: []string{writer}}}}
		if len(readers) > 0 {
			body.Bindings = append(body.Bindings, BackupIAMBinding{Role: "roles/storage.objectViewer", Members: readers})
		}
		return body
	}
	bodies := []any{
		BackupTagBody{ShortName: p.Protection.DenyPolicy.TagKey, Description: marker},
		BackupTagBody{ShortName: "permanent-home", Description: marker},
		BackupTagBody{ShortName: "permanent-dr", Description: marker},
		bucket(p.Bucket, c.Region(), false),
		bucket(r.DRBucket, r.Regions[0], true),
		iam(p.Bucket, host, homeViewers),
		iam(r.DRBucket, transfer, viewers),
		BackupTagBindingBody{Parent: "//storage.googleapis.com/projects/_/buckets/" + p.Bucket, Location: c.Region(), Class: "permanent-home"},
		BackupTagBindingBody{Parent: "//storage.googleapis.com/projects/_/buckets/" + r.DRBucket, Location: r.Regions[0], Class: "permanent-dr"},
		BackupDenyBody{PolicyID: "ctrldb-" + c.Environment() + "-backup-home", Class: "permanent-home", Bucket: p.Bucket},
		BackupDenyBody{PolicyID: "ctrldb-" + c.Environment() + "-backup-dr", Class: "permanent-dr", Bucket: r.DRBucket},
	}
	collections := []string{"tagKeys", "tagValues", "tagValues", "buckets", "buckets", "bucketIamPolicy", "bucketIamPolicy", "tagBindings", "tagBindings", "denyPolicies", "denyPolicies"}
	depends := [][]string{{}, {"backup-tag-key"}, {"backup-tag-key"}, {}, {}, {"backup", "host-identity", "transfer-identity"}, {"dr-backup", "transfer-identity"}, {"backup", "backup-tag-home", "backup-iam"}, {"dr-backup", "backup-tag-dr", "dr-backup-iam"}, {"backup-tag-binding", "host-identity"}, {"dr-backup-tag-binding", "transfer-identity"}}
	indirect := [][]string{{"tag key deletion state"}, nil, nil, {"soft-deleted objects and bucket metadata"}, {"noncurrent object versions", "soft-deleted objects and bucket metadata"}, nil, nil, nil, nil, {"permanent deletion denial for every principal"}, {"permanent deletion denial for every principal"}}
	var requests []ResourceCreationRequest
	for i, kind := range BackupStorageKinds {
		raw, err := json.Marshal(bodies[i])
		if err != nil {
			return nil, invalid
		}
		requests = append(requests, ResourceCreationRequest{ResourceID: kind, Collection: collections[i], Project: c.Project(), DependsOn: depends[i], IndirectResources: indirect[i], Body: raw})
	}
	return requests, nil
}

func jsonInt(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// BackupStorageRequests returns the reviewed protected home/DR storage
// requests in dispatch order. Existing resources are never adopted here.
func (p Plan) BackupStorageRequests(at time.Time) ([]ResourceCreationRequest, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return nil, rejected("backup storage review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || len(w.BackupStorageRequests) != len(BackupStorageKinds) {
		return nil, rejected("backup storage review missing; regenerate the plan")
	}
	return w.BackupStorageRequests, nil
}

// wholeHours admits the Storage Transfer repeat intervals: one to 24 hours.
func wholeHours(value string) bool {
	d, err := time.ParseDuration(value)
	return err == nil && d >= time.Hour && d <= 24*time.Hour && d%time.Hour == 0
}
