// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// Historical input only, without an automation gate, native custody, network
// clients or effect capabilities. Resume must authenticate the new envelope,
// verify enrollment and current resources, and independently observe the live
// held owner before retaining any startup authority.
type maintenanceResumeHistory struct {
	stopped *maintenanceSession
	seal    maintenanceStopSeal
	bootID  string
}

// All values come from independently verified original enrollment/configuration.
// The sealed journal may not select its own engine, containers or backup target.
type maintenanceResumeInputs struct {
	engine                     host.EngineFiles
	services                   maintenanceServices
	backupBucket, backupPrefix string
}

// A fresh request replaces the expired short host request, never an expired
// cloud acquisition. The previous lease must still be live and the new held
// record must continue it; an observed ownership gap requires manual recovery.
func validMaintenanceResumeRequest(previous, next ParsedMaintenanceRequest, sealedAt, now time.Time) bool {
	return !now.IsZero() && now.Location() == time.UTC && !now.Before(sealedAt) &&
		next.fresh(now) && next.review.Action == "restart" &&
		previous.binding == next.binding && bytes.Equal(previous.request.Review, next.request.Review) &&
		previous.request.ApprovalSHA256 == next.request.ApprovalSHA256 &&
		previous.request.AcquisitionSHA256 == next.request.AcquisitionSHA256 &&
		next.request.IssuedAt.After(sealedAt) && next.request.IssuedAt.After(previous.request.IssuedAt) &&
		(previous.prior.SHA256() == next.prior.SHA256()) == (previous.request.LockGeneration == next.request.LockGeneration) &&
		next.prior.ContinuesAcrossSeal(previous.prior, sealedAt, now)
}

// CanResume checks detached request continuity only. The controller must retain
// its live ownership guard, and the host must independently verify its seal,
// new boot and current provider owner before any recovery effect.
func (previous ParsedMaintenanceRequest) CanResume(next ParsedMaintenanceRequest, sealedAt, now time.Time) bool {
	return validMaintenanceResumeRequest(previous, next, sealedAt, now)
}

func (h *maintenanceResumeHistory) current(ctx context.Context, next ParsedMaintenanceRequest, bootID string, now time.Time) bool {
	return h != nil && h.stopped != nil && ctx != nil && ctx.Err() == nil &&
		bootID == h.bootID && bootID != h.seal.StoppedBootID &&
		validMaintenanceResumeRequest(h.stopped.request, next, h.seal.RecordedAt, now) &&
		h.stopped.checkJournal() == nil
}

func readMaintenanceResumeHistory(ctx context.Context, root *os.Root, next ParsedMaintenanceRequest, authorizationSHA, bootID string, expected maintenanceResumeInputs, now time.Time) (*maintenanceResumeHistory, error) {
	fail := func() (*maintenanceResumeHistory, error) { return nil, ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || root == nil || !next.fresh(now) ||
		!hashPattern.MatchString(authorizationSHA) || !bootIDPattern.MatchString(bootID) ||
		bootID == "00000000-0000-0000-0000-000000000000" || expected.engine.SHA256() == "" ||
		expected.backupBucket == "" || expected.backupPrefix == "" {
		return fail()
	}
	dir, err := openMaintenanceDirectory(root)
	if err != nil {
		return fail()
	}
	defer func() { _ = dir.Close() }()
	directoryInfo, err := dir.Stat(".")
	if err != nil {
		return fail()
	}
	read := func(name string, limit int64) (*enrollmentFileRecord, error) {
		if ctx.Err() != nil {
			return nil, ErrMaintenanceRequest
		}
		before, err := dir.Lstat(name)
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		raw, err := readEnrollmentFile(dir, name, limit)
		after, statErr := dir.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) || ctx.Err() != nil {
			return nil, ErrMaintenanceRequest
		}
		return &enrollmentFileRecord{data: raw, identity: after}, nil
	}
	sealFile, err := read(maintenanceStopSealName, maxMaintenanceStopSealBytes)
	var seal maintenanceStopSeal
	if err != nil || !decodeAutomationRecord(sealFile.data, &seal) ||
		seal.AuthorizationSHA256 != authorizationSHA || seal.EngineSHA256 != expected.engine.SHA256() ||
		seal.StoppedBootID == bootID || len(seal.Records) < 21 || len(seal.Records) > 85 {
		return fail()
	}
	previous, err := ParseMaintenanceRequest(seal.Request, seal.RecordedAt)
	if err != nil || !validMaintenanceResumeRequest(previous, next, seal.RecordedAt, now) {
		return fail()
	}
	intentFile, err := read(maintenanceIntentName, 4096)
	var intent MaintenanceIntent
	if err != nil || !decodeAutomationRecord(intentFile.data, &intent) ||
		intent.Schema != "HostMaintenanceIntentV1" || intent.OperationID != previous.review.OperationID ||
		intent.Action != previous.review.Action || intent.AuthorizationSHA256 != authorizationSHA {
		return fail()
	}
	stopped := &maintenanceSession{root: root, directoryInfo: directoryInfo, intentInfo: intentFile.identity,
		intent: intent, intentBytes: intentFile.data, request: previous, engineFiles: expected.engine, services: &expected.services,
		backupBucket: expected.backupBucket, backupPrefix: expected.backupPrefix, stopSealFile: sealFile}
	pending := make(map[string]string, len(seal.Records))
	for name, digest := range seal.Records {
		pending[name] = digest
	}
	if pending[maintenanceIntentName] != maintenanceDigest(intentFile.data) {
		return fail()
	}
	delete(pending, maintenanceIntentName)
	load := func(name string, destination **enrollmentFileRecord) bool {
		digest, exists := pending[name]
		if !exists {
			return false
		}
		file, err := read(name, 8192)
		if err != nil || maintenanceDigest(file.data) != digest {
			return false
		}
		*destination = file
		delete(pending, name)
		return true
	}
	for index := 1; index <= 64; index++ {
		name := maintenanceRefreshName(index)
		if _, exists := pending[name]; !exists {
			break
		}
		var file *enrollmentFileRecord
		if !load(name, &file) {
			return fail()
		}
		stopped.refreshFiles = append(stopped.refreshFiles, *file)
	}
	for name, destination := range map[string]**enrollmentFileRecord{
		maintenancePauseIntentName: &stopped.pauseFiles[0], maintenancePauseOutcomeName: &stopped.pauseFiles[1],
		maintenanceDrainName: &stopped.drainFile, maintenanceBridgeName: &stopped.bridgeFile,
		maintenanceBytesName: &stopped.bytesFile, maintenanceRouteBytesName: &stopped.routeBytesFile,
		maintenanceProviderBoundaryName: &stopped.providerBoundaryFile,
		maintenanceEngineStopIntentName: &stopped.engineStopIntentFile,
	} {
		if !load(name, destination) {
			return fail()
		}
	}
	for index := range 2 {
		for stage := range 3 {
			if !load(maintenanceServiceStopNames[index][stage], &stopped.serviceStopFiles[index][stage]) ||
				!load(maintenanceEngineStopNames[index][stage], &stopped.engineStopFiles[index][stage]) {
				return fail()
			}
		}
	}
	history := &maintenanceResumeHistory{stopped, seal, bootID}
	if len(pending) != 0 || !history.current(ctx, next, bootID, now) {
		return fail()
	}
	return history, nil
}
