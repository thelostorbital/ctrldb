// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

type growthBackupUsage struct {
	StartingHomeBytes  int64 `json:"startingHomeBytes"`
	StartingDRBytes    int64 `json:"startingDRBytes"`
	BaseBackupCount    int64 `json:"baseBackupCount"`
	BytesPerBaseBackup int64 `json:"bytesPerBaseBackup"`
	PITRBytes          int64 `json:"pitrBytes"`
	OtherNewBytes      int64 `json:"otherNewBytes"`
}
type growthMonthlyWorkload struct {
	Storage                  map[string]pricing.RegionalStandardStorageUsage
	Backup                   growthBackupUsage
	CopyBytes, InternetBytes int64
	Restore                  RestoreComputeUsage
	Services                 growthServiceUsage
	Network                  growthNetworkUsage
	Archive                  pricing.RegionalArchiveUsage
	Transfer                 growthTransferUsage
}

// This is consistency between explicit assumptions, not observed inventory,
// complete workload coverage, a fresh price or permission to grow a disk.
type growthWorkloadEvidence struct {
	document  []byte
	sourceSHA string
	seconds   int64
}

func (v growthWorkloadEvidence) JSON() []byte { return bytes.Clone(v.document) }
func checkGrowthMonthlyWorkload(source *diskGrowthSource, u growthMonthlyWorkload, month, now time.Time) (growthWorkloadEvidence, error) {
	fail := func() (growthWorkloadEvidence, error) {
		return growthWorkloadEvidence{}, catalogReadError(ReadFailureInvalid)
	}
	storage, err := growthStorageInputs(source, u.Storage, month, now)
	if err != nil {
		return fail()
	}
	services, err := growthServiceInputs(source, u.Services, month, now)
	if err != nil || services.sourceSHA != storage.sourceSHA {
		return fail()
	}
	network, err := growthNetworkInputs(source, u.Network, month, now)
	if err != nil || network.sourceSHA != storage.sourceSHA {
		return fail()
	}
	archive, err := growthArchiveInputs(source, u.Archive, month, now)
	if err != nil || archive.sourceSHA != storage.sourceSHA {
		return fail()
	}
	transfer, err := growthTransferInputs(source, u.Transfer, month, now)
	if err != nil || transfer.sourceSHA != storage.sourceSHA {
		return fail()
	}
	copyBasis, err := growthCopyInputs(source, u.CopyBytes, month, now)
	if err != nil || copyBasis.sourceSHA != storage.sourceSHA {
		return fail()
	}
	internet, err := growthInternetInputs(source, u.InternetBytes, month, now)
	if err != nil || internet.sourceSHA != storage.sourceSHA {
		return fail()
	}
	if !u.Restore.NATVMTimeCoveredBy(u.Network.NAT) || u.InternetBytes < u.Network.NAT.OutboundBytes {
		return fail()
	}
	policy, err := source.plan.DiskGrowthBackupPolicy(month, approvedAt(source.approval))
	if err != nil || u.Backup.BaseBackupCount < policy.MinimumBaseBackups || (policy.PITREnabled && u.Backup.PITRBytes <= 0) {
		return fail()
	}
	at := approvedAt(source.approval)
	review, err := source.plan.Review(at)
	if err != nil || review.Validity != "current" {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema     string `json:"schema"`
		PlanSHA256 string `json:"planSha256"`
		Seconds    int64  `json:"seconds"`
		growthBackupUsage
	}{"BackupGrowthForecastV1", review.DocumentSHA256, services.seconds, u.Backup})
	if err != nil {
		return fail()
	}
	growth, err := provision.ParseBackupGrowthForecast(raw, source.plan, at)
	if err != nil {
		return fail()
	}
	type bucket struct {
		ResourceID       string `json:"resourceId"`
		LiveBytes        int64  `json:"liveBytes"`
		NoncurrentBytes  int64  `json:"noncurrentBytes"`
		SoftDeletedBytes int64  `json:"softDeletedBytes"`
		ClassAOperations int64  `json:"classAOperations"`
		ClassBOperations int64  `json:"classBOperations"`
	}
	var buckets []bucket
	for _, p := range storage.profiles {
		b := u.Storage[p.ResourceID]
		buckets = append(buckets, bucket{p.ResourceID, b.LiveBytes, b.NoncurrentBytes, b.SoftDeletedBytes, b.ClassAOperations, b.ClassBOperations})
	}
	raw, err = json.Marshal(struct {
		Schema     string   `json:"schema"`
		PlanSHA256 string   `json:"planSha256"`
		Seconds    int64    `json:"seconds"`
		Buckets    []bucket `json:"buckets"`
	}{"StorageForecastV1", review.DocumentSHA256, services.seconds, buckets})
	if err != nil {
		return fail()
	}
	forecast, err := provision.ParseStorageForecast(raw, source.plan, at)
	if err != nil || !growth.CoveredBy(source.plan, forecast, services.seconds, u.CopyBytes, at) {
		return fail()
	}
	// Canonicalize routes before retaining the caller's assumptions. All other
	// fields are value types or maps encoded with deterministic JSON key order.
	u.Transfer.Routes = transfer.forecast.Routes()
	if u.Transfer.Routes == nil {
		u.Transfer.Routes = []provision.ComputeTransferRoute{}
	}
	document, err := json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256 string
		Month                                                       time.Time
		Seconds                                                     int64
		Workload                                                    growthMonthlyWorkload
		BackupPolicy                                                provision.DiskGrowthBackupPolicy
		StorageForecast, BackupGrowthForecast                       json.RawMessage
		CompleteWorkloadCoverage                                    bool
	}{"DiskGrowthWorkloadV1", storage.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, month, services.seconds, u, policy, forecast.JSON(), growth.JSON(), false})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return growthWorkloadEvidence{document, storage.sourceSHA, services.seconds}, nil
}
