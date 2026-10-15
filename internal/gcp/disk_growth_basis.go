// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// All historical inputs are loaded before any fresh observation is issued.
// Later stages may re-read these records, but may not expand the source set or
// silently replace the recovery record set underneath an existing digest.
type diskGrowthBasis struct {
	source                        *diskGrowthSource
	boot                          growthBootEvidence
	recovery                      *diskGrowthRecovery
	protection                    BackupConfigurationRequest
	storage                       []growthRetainedTarget
	secrets                       []growthSecretTarget
	router                        growthRouterTarget
	sourceSHA, recoveryRecordsSHA string
}

func readDiskGrowthBasis(directory control.StateDirectory, applyOperation, recoveryOperation string, now time.Time) (*diskGrowthBasis, error) {
	stage := "source"
	fail := func() (*diskGrowthBasis, error) { return nil, fmt.Errorf("%w: %s", errDiskGrowthSource, stage) }
	source, err := readDiskGrowthSource(directory, applyOperation, now)
	if err != nil {
		return fail()
	}
	stage = "recovery"
	recovery, err := readDiskGrowthRecovery(source, recoveryOperation, now)
	if err != nil {
		return fail()
	}
	stage = "protection"
	protection, err := source.originalBackupConfiguration()
	if err != nil {
		return fail()
	}
	stage = "retained storage identities"
	storage, err := growthRetainedTargets(source)
	if err != nil {
		return fail()
	}
	stage = "original secret identities"
	secrets, err := source.originalSecrets()
	if err != nil {
		return fail()
	}
	stage = "original router identity"
	router, err := source.originalRouter()
	if err != nil {
		return fail()
	}
	stage = "original boot enrollment and activation"
	boot, err := source.originalBootEvidence()
	if err != nil {
		return fail()
	}
	stage = "historical record integrity"
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	records, err := json.Marshal(recovery.records.files)
	if err != nil {
		return fail()
	}
	basis := &diskGrowthBasis{source, boot, recovery, protection, storage, secrets, router, backupHash(files), backupHash(records)}
	if !basis.current(now) {
		return fail()
	}
	return basis, nil
}

func (b *diskGrowthBasis) current(now time.Time) bool {
	if b == nil || b.source == nil || b.boot.grant == nil || b.boot.storage.SHA256() == "" || b.recovery == nil || b.recovery.records == nil || !iamValidUTC(now) || now.Before(b.source.completion.CompletedAt) || now.Before(b.recovery.verifiedAt) || !now.Before(b.recovery.validUntil) || !b.source.unchanged() || !b.recovery.records.unchanged() {
		return false
	}
	source, err := json.Marshal(b.source.files)
	if err != nil || backupHash(source) != b.sourceSHA {
		return false
	}
	recovery, err := json.Marshal(b.recovery.records.files)
	return err == nil && backupHash(recovery) == b.recoveryRecordsSHA
}
