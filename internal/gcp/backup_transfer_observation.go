// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"regexp"
	"time"
)

var backupTransferOperationName = regexp.MustCompile(`^transferOperations/[A-Za-z0-9][A-Za-z0-9._~-]{0,255}$`)

// BackupTransferJobObservation compares configuration with an original creation
// receipt. It does not establish deletion custody or operation quiescence:
// latestOperationName is only the most recent operation, not an inventory.
type BackupTransferJobObservation struct {
	Name, BindingSHA256, SHA256, LatestOperationName string
	CreatedAt, ModifiedAt, ObservedAt                time.Time
}

type backupTransferJobWire struct {
	backupTransferBody
	CreationTime         string `json:"creationTime"`
	LastModificationTime string `json:"lastModificationTime"`
	LatestOperationName  string `json:"latestOperationName,omitempty"`
}

// CompareJob rejects configuration drift and same-name replacement. The original
// creation timestamp must come from a durable creation/adoption receipt, never
// from the response being compared. Status is explicit because an enabled job
// and a disabled job cannot satisfy the same activation check. No write authority
// is conveyed, and the provider does not expose an immutable UID or etag here.
func (p BackupTransferPlan) CompareJob(raw []byte, originalCreated, now time.Time, status string) (BackupTransferJobObservation, error) {
	if p.binding == "" || originalCreated.IsZero() || now.IsZero() || originalCreated.After(now) || (status != "ENABLED" && status != "DISABLED") {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	var desired backupTransferBody
	if json.Unmarshal(p.job, &desired) != nil {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	desired.Status = status
	var wire backupTransferJobWire
	const keys = "name description projectId serviceAccount status transferSpec gcsDataSource gcsDataSink bucketName path transferOptions overwriteWhen deleteObjectsFromSourceAfterTransfer deleteObjectsUniqueInSink creationTime lastModificationTime latestOperationName"
	if !backupAuditExactJSON(raw, keys) || decodeNetworkProviderJSON(raw, &wire) != nil || wire.backupTransferBody != desired {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	created, err := time.Parse(time.RFC3339Nano, wire.CreationTime)
	if err != nil || !created.Equal(originalCreated) {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	modified, err := time.Parse(time.RFC3339Nano, wire.LastModificationTime)
	if err != nil || modified.Before(created) || modified.After(now) || (wire.LatestOperationName != "" && !backupTransferOperationName.MatchString(wire.LatestOperationName)) {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	wire.CreationTime, wire.LastModificationTime = created.UTC().Format(time.RFC3339Nano), modified.UTC().Format(time.RFC3339Nano)
	canonical, err := json.Marshal(wire)
	if err != nil {
		return BackupTransferJobObservation{}, errBackupDeny
	}
	return BackupTransferJobObservation{Name: desired.Name, BindingSHA256: p.binding, SHA256: backupHash(canonical), LatestOperationName: wire.LatestOperationName, CreatedAt: created.UTC(), ModifiedAt: modified.UTC(), ObservedAt: now.UTC()}, nil
}
