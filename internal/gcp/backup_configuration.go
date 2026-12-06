// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// BackupConfigurationRequest identifies both original protected buckets and
// policies. Receipts must come from the operation's durable creation/adoption
// evidence, never be inferred from a matching current name.
type BackupConfigurationRequest struct {
	Home, DR                   BackupDenyRequest
	HomeBucket, DRBucket       control.BucketDescriptor
	HomePolicyUID, DRPolicyUID string
}

// BackupConfigurationObservation is read-only configuration evidence. It does
// not authorize writes and does not attest effective permissions, probe results,
// log delivery, backup continuity, independent copying or successful restoration.
// Its bytes bind the manifest and exact provider incarnations observed together.
type BackupConfigurationObservation struct {
	data       []byte
	hash       string
	observedAt time.Time
}

func (o BackupConfigurationObservation) JSON() []byte          { return bytes.Clone(o.data) }
func (o BackupConfigurationObservation) SHA256() string        { return o.hash }
func (o BackupConfigurationObservation) ObservedAt() time.Time { return o.observedAt }

type backupConfigurationBucket struct {
	Bucket             BackupBucketObservation
	IAMEtag, IAMSHA256 string
	Deny               BackupDenyObservation
}
type backupConfigurationSnapshot struct {
	ManifestSHA256 string
	Home, DR       backupConfigurationBucket
	AuditSHA256    string
}

func validateBackupConfiguration(r BackupConfigurationRequest) error {
	if r.Home.Class != BackupHome || r.DR.Class != BackupDR || r.Home.Configuration.Revision() != r.DR.Configuration.Revision() || r.Home.ProjectNumber != r.DR.ProjectNumber || r.Home.TagKeyID != r.DR.TagKeyID || r.Home.TagValueID == r.DR.TagValueID || r.Home.PolicyID == r.DR.PolicyID || r.Home.Writer.UniqueID == r.DR.Writer.UniqueID || !backupUID.MatchString(r.HomePolicyUID) || !backupUID.MatchString(r.DRPolicyUID) || r.HomePolicyUID == r.DRPolicyUID {
		return errBackupDeny
	}
	for _, request := range []BackupDenyRequest{r.Home, r.DR} {
		if _, err := backupTarget(request); err != nil {
			return err
		}
	}
	return nil
}

func (client *ReadClient) readBackupConfigurationBucket(ctx context.Context, common commandContext, r BackupDenyRequest, original control.BucketDescriptor, uid string, started time.Time) (backupConfigurationBucket, error) {
	var result backupConfigurationBucket
	target, err := backupTarget(r)
	if err != nil {
		return result, err
	}
	raw, err := client.readBackupBucketMetadata(ctx, common, target.bucket)
	if err != nil {
		return result, errBackupDeny
	}
	result.Bucket, err = compareBackupBucket(raw, r, original, client.clock().UTC())
	if err != nil {
		return backupConfigurationBucket{}, err
	}
	result.Bucket.ObservedAt = started
	raw, err = client.readBackupBucketPolicy(ctx, common, target.bucket)
	if err != nil {
		return backupConfigurationBucket{}, errBackupDeny
	}
	result.IAMEtag, result.IAMSHA256, err = compareBackupIAM(raw, r)
	if err != nil {
		return backupConfigurationBucket{}, err
	}
	if err := client.verifyBackupWriterAccount(ctx, common, r.Writer); err != nil {
		return backupConfigurationBucket{}, err
	}
	if err := client.verifyBackupWriterKeys(ctx, common, r.Writer.Email); err != nil {
		return backupConfigurationBucket{}, err
	}
	tags, err := client.observeBackupTags(ctx, common, r)
	if err != nil {
		return backupConfigurationBucket{}, err
	}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil {
		return backupConfigurationBucket{}, err
	}
	raw, err = client.readBackupDenyPolicy(ctx, common, r.PolicyID)
	if err != nil {
		return backupConfigurationBucket{}, errBackupDeny
	}
	result.Deny, err = policy.Compare(raw, uid, client.clock().UTC())
	if err != nil {
		return backupConfigurationBucket{}, err
	}
	result.Deny.Tags, result.Deny.ObservedAt = tags, started
	return result, nil
}

// ObserveBackupConfiguration requires two matching complete observations within
// one freshness window. All provider reads use one verified account/project;
// component timestamps start at the outer boundary, not their last query.
// This is not an atomic provider snapshot or a replacement for live probes.
func (client *ReadClient) ObserveBackupConfiguration(ctx context.Context, account string, r BackupConfigurationRequest) (BackupConfigurationObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || validateBackupConfiguration(r) != nil {
		return BackupConfigurationObservation{}, stagedStep("backup configuration", 1, errBackupDeny)
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupConfigurationObservation{}, stagedStep("backup configuration", 2, errBackupDeny)
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	c := r.Home.Configuration
	common, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project(), region: c.Region(), zone: c.Zone()})
	if err != nil {
		// The caller-visible error stays errBackupDeny; only the name nests.
		named, _ := stagedStep("backup configuration", 3, err).(stagedError)
		return BackupConfigurationObservation{}, stagedError{errBackupDeny, named.stage}
	}
	if common.projectNumber != r.Home.ProjectNumber {
		return BackupConfigurationObservation{}, stagedStep("backup configuration", 10, errBackupDeny)
	}
	var previous backupConfigurationSnapshot
	for i := 0; i < 2; i++ {
		snapshot := backupConfigurationSnapshot{ManifestSHA256: c.Revision()}
		snapshot.Home, err = client.readBackupConfigurationBucket(ctx, common, r.Home, r.HomeBucket, r.HomePolicyUID, started)
		if err != nil {
			return BackupConfigurationObservation{}, stagedStep("backup configuration", 4, err)
		}
		snapshot.DR, err = client.readBackupConfigurationBucket(ctx, common, r.DR, r.DRBucket, r.DRPolicyUID, started)
		if err != nil {
			return BackupConfigurationObservation{}, stagedStep("backup configuration", 5, err)
		}
		snapshot.AuditSHA256, err = client.readBackupAuditSnapshot(ctx, common)
		if err != nil {
			return BackupConfigurationObservation{}, stagedStep("backup configuration", 6, err)
		}
		if i > 0 && snapshot != previous {
			return BackupConfigurationObservation{}, stagedStep("backup configuration", 7, errBackupDeny)
		}
		previous = snapshot
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupConfigurationObservation{}, stagedStep("backup configuration", 8, errBackupDeny)
	}
	data, err := json.Marshal(previous)
	if err != nil {
		return BackupConfigurationObservation{}, stagedStep("backup configuration", 9, errBackupDeny)
	}
	return BackupConfigurationObservation{data, backupHash(data), started}, nil
}
