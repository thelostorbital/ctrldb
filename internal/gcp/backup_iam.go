// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// BackupIAMObservation verifies only the direct bucket policy. Inherited
// project/folder/organization grants require separate effective-access proof.
// No mutation or write authorization is conveyed by this observation.
type BackupIAMObservation struct {
	Bucket             BackupBucketObservation
	Etag, PolicySHA256 string
	ObservedAt         time.Time
}

type backupAllowPolicy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
	Etag    string `json:"etag"`
	Version *int64 `json:"version,omitempty"`
}

func backupViewer(member string) bool {
	if !iamMemberValuePattern.MatchString(member) || member == "principalSet://goog/public:all" {
		return false
	}
	for _, prefix := range []string{"user:", "group:", "serviceAccount:", "domain:", "principal://", "principalSet://"} {
		if strings.HasPrefix(member, prefix) {
			return true
		}
	}
	return false
}

// Storage SetIamPolicy returns a resource envelope and an explicit version;
// the pinned SDK's get-iam-policy selects only bindings and etag. Validate the
// complete response and target before projecting to that readback shape. The
// original response remains in the journal, and bucket incarnation checks still
// bracket both policy readbacks.
func compareBackupIAMResponse(raw []byte, r BackupDenyRequest) (string, string, error) {
	target, err := backupTarget(r)
	if err != nil {
		return "", "", err
	}
	var fields map[string]json.RawMessage
	if len(raw) > 64<<10 || decodeNetworkProviderJSON(raw, &fields) != nil || len(fields) != 5 {
		return "", "", errBackupDeny
	}
	for key, value := range fields {
		if !slices.Contains([]string{"bindings", "etag", "version", "kind", "resourceId"}, key) || string(value) == "null" {
			return "", "", errBackupDeny
		}
	}
	var kind, resource string
	if json.Unmarshal(fields["kind"], &kind) != nil || kind != "storage#policy" || json.Unmarshal(fields["resourceId"], &resource) != nil || resource != "projects/_/buckets/"+target.bucket {
		return "", "", errBackupDeny
	}
	delete(fields, "kind")
	delete(fields, "resourceId")
	policy, err := json.Marshal(fields)
	if err != nil {
		return "", "", errBackupDeny
	}
	if _, _, err := compareBackupIAM(policy, r); err != nil {
		return "", "", err
	}
	// The exact profile forbids conditions; validate version above, then omit it
	// only from this response projection. Read-only version drift stays checked.
	delete(fields, "version")
	projected, err := json.Marshal(fields)
	if err != nil {
		return "", "", errBackupDeny
	}
	return compareBackupIAM(projected, r)
}

func compareBackupIAM(raw []byte, r BackupDenyRequest) (string, string, error) {
	if _, err := backupTarget(r); err != nil {
		return "", "", err
	}
	var desired struct {
		Spec struct {
			PBM struct {
				Protection  struct{ Viewers []string }
				Replication struct{ TransferServiceAccount string }
			}
		}
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &desired) != nil {
		return "", "", errBackupDeny
	}
	transfer := "serviceAccount:" + desired.Spec.PBM.Replication.TransferServiceAccount
	viewers := slices.Clone(desired.Spec.PBM.Protection.Viewers)
	slices.Sort(viewers)
	writer := "serviceAccount:" + r.Writer.Email
	for i, member := range viewers {
		if !backupViewer(member) || member == writer || (i > 0 && member == viewers[i-1]) || (r.Class == BackupDR && member == "serviceAccount:"+r.Configuration.HostServiceAccount()) {
			return "", "", errBackupDeny
		}
	}
	// The transfer service needs source object reads independently of optional viewers.
	if r.Class == BackupHome && !slices.Contains(viewers, transfer) {
		viewers = append(viewers, transfer)
		slices.Sort(viewers)
	}
	var wire backupAllowPolicy
	if len(raw) > 64<<10 || decodeNetworkProviderJSON(raw, &wire) != nil || !backupAllowExactKeys(raw) || !iamEtagPattern.MatchString(wire.Etag) || (wire.Version != nil && *wire.Version != 1 && *wire.Version != 3) {
		return "", "", errBackupDeny
	}
	// The pinned SDK requests IAM policy v3, but selects only bindings and
	// etag. Conditions remain in bindings and are rejected by this fixed profile.
	expectedCount := 2
	if len(viewers) > 0 {
		expectedCount++
	}
	if len(wire.Bindings) != expectedCount {
		return "", "", errBackupDeny
	}
	seen := map[string]bool{}
	for i := range wire.Bindings {
		binding := &wire.Bindings[i]
		if seen[binding.Role] {
			return "", "", errBackupDeny
		}
		seen[binding.Role] = true
		slices.Sort(binding.Members)
		switch binding.Role {
		case "roles/storage.objectUser":
			if !slices.Equal(binding.Members, []string{writer}) {
				return "", "", errBackupDeny
			}
		case "roles/storage.legacyBucketReader":
			metadata := append([]string{transfer}, viewers...)
			slices.Sort(metadata)
			if !slices.Equal(binding.Members, slices.Compact(metadata)) {
				return "", "", errBackupDeny
			}
		case "roles/storage.objectViewer":
			if len(viewers) == 0 || !slices.Equal(binding.Members, viewers) {
				return "", "", errBackupDeny
			}
		default:
			return "", "", errBackupDeny
		}
	}
	if !seen["roles/storage.objectUser"] || !seen["roles/storage.legacyBucketReader"] {
		return "", "", errBackupDeny
	}
	slices.SortFunc(wire.Bindings, func(a, b struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	}) int {
		return strings.Compare(a.Role, b.Role)
	})
	// Retain the observed version distinction in the fingerprint to detect drift.
	canonical, err := json.Marshal(wire)
	if err != nil {
		return "", "", errBackupDeny
	}
	return wire.Etag, backupHash(canonical), nil
}

func backupAllowExactKeys(raw []byte) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	for key, value := range object {
		if !slices.Contains([]string{"bindings", "etag", "version"}, key) || string(value) == "null" {
			return false
		}
	}
	var wire struct {
		Bindings []map[string]json.RawMessage `json:"bindings"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return false
	}
	for _, binding := range wire.Bindings {
		if len(binding) != 2 {
			return false
		}
		for key, value := range binding {
			if (key != "role" && key != "members") || string(value) == "null" {
				return false
			}
		}
	}
	return true
}

// ObserveBackupIAM brackets two exact direct-policy reads with original bucket
// incarnation/settings reads. A policy attached to a same-name replacement
// cannot satisfy the operation's original bucket descriptor.
func (client *ReadClient) ObserveBackupIAM(ctx context.Context, account string, r BackupDenyRequest, original control.BucketDescriptor) (BackupIAMObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return BackupIAMObservation{}, errBackupDeny
	}
	target, err := backupTarget(r)
	if err != nil {
		return BackupIAMObservation{}, err
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupIAMObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	before, err := client.ObserveBackupBucket(ctx, account, r, original)
	if err != nil {
		return BackupIAMObservation{}, err
	}
	common := commandContext{account: account, project: r.Configuration.Project(), projectNumber: r.ProjectNumber}
	var result BackupIAMObservation
	for i := 0; i < 2; i++ {
		raw, err := client.readBackupBucketPolicy(ctx, common, target.bucket)
		if err != nil {
			return BackupIAMObservation{}, errBackupDeny
		}
		etag, hash, err := compareBackupIAM(raw, r)
		if err != nil {
			return BackupIAMObservation{}, err
		}
		if i > 0 && (result.Etag != etag || result.PolicySHA256 != hash) {
			return BackupIAMObservation{}, errBackupDeny
		}
		result.Etag, result.PolicySHA256 = etag, hash
	}
	after, err := client.ObserveBackupBucket(ctx, account, r, original)
	if err != nil {
		return BackupIAMObservation{}, err
	}
	before.ObservedAt, after.ObservedAt = started, started
	finished := client.clock().UTC()
	if before != after || ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupIAMObservation{}, errBackupDeny
	}
	result.Bucket, result.ObservedAt = before, started
	return result, nil
}
