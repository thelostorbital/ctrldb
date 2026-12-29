// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceStopSealName = "stop.completed.json"
const maxMaintenanceStopSealBytes = MaxMaintenanceEnvelopeBytes + (16 << 10)

// The seal proves only that this host process completed the ordered stop
// journal on StoppedBootID. It is never resume permission or fence completion.
// Recovery must authenticate a fresh request, independently observe ownership
// and original resources, and prove a different current kernel boot.
type maintenanceStopSeal struct {
	Schema              string            `json:"schema"`
	OperationID         string            `json:"operationId"`
	AuthorizationSHA256 string            `json:"authorizationSHA256"`
	EngineSHA256        string            `json:"engineSHA256"`
	StoppedBootID       string            `json:"stoppedBootId"`
	Request             json.RawMessage   `json:"request"`
	RequestSHA256       string            `json:"requestSHA256"`
	Records             map[string]string `json:"records"`
	RecordedAt          time.Time         `json:"recordedAt"`
}

// Include every prerequisite and every queued/completed service and engine
// outcome. Missing entries never become a shorter, apparently complete seal.
func (s *maintenanceSession) stoppedRecords() (map[string]string, bool) {
	if s == nil || len(s.intentBytes) == 0 || len(s.refreshFiles) > 64 {
		return nil, false
	}
	records := map[string]string{maintenanceIntentName: maintenanceDigest(s.intentBytes)}
	add := func(name string, file *enrollmentFileRecord) bool {
		if file == nil || len(file.data) == 0 {
			return false
		}
		records[name] = maintenanceDigest(file.data)
		return true
	}
	for i := range s.refreshFiles {
		if !add(maintenanceRefreshName(i+1), &s.refreshFiles[i]) {
			return nil, false
		}
	}
	for name, file := range map[string]*enrollmentFileRecord{
		maintenancePauseIntentName: s.pauseFiles[0], maintenancePauseOutcomeName: s.pauseFiles[1],
		maintenanceDrainName: s.drainFile, maintenanceBridgeName: s.bridgeFile,
		maintenanceBytesName: s.bytesFile, maintenanceRouteBytesName: s.routeBytesFile,
		maintenanceProviderBoundaryName: s.providerBoundaryFile,
		maintenanceEngineStopIntentName: s.engineStopIntentFile,
	} {
		if !add(name, file) {
			return nil, false
		}
	}
	for index := range 2 {
		for stage := range 3 {
			if !add(maintenanceServiceStopNames[index][stage], s.serviceStopFiles[index][stage]) ||
				!add(maintenanceEngineStopNames[index][stage], s.engineStopFiles[index][stage]) {
				return nil, false
			}
		}
		var completed maintenanceEngineStopOutcomeRecord
		if !decodeAutomationRecord(s.engineStopFiles[index][2].data, &completed) ||
			completed.Receipt.Result != "done" || !completed.Receipt.StoppedVerified {
			return nil, false
		}
	}
	return records, true
}

func (s *maintenanceSession) validStopSeal(seal maintenanceStopSeal) bool {
	if s == nil || seal.Schema != "HostMaintenanceStopCompletedV1" ||
		seal.OperationID != s.intent.OperationID || seal.AuthorizationSHA256 != s.intent.AuthorizationSHA256 ||
		!hashPattern.MatchString(seal.AuthorizationSHA256) || seal.EngineSHA256 != s.engineFiles.SHA256() ||
		!hashPattern.MatchString(seal.EngineSHA256) || !bootIDPattern.MatchString(seal.StoppedBootID) ||
		seal.StoppedBootID == "00000000-0000-0000-0000-000000000000" ||
		!maintenanceEngineTime(seal.RecordedAt) || seal.RecordedAt.Before(s.intent.CreatedAt) ||
		seal.RequestSHA256 != s.request.SHA256() || maintenanceDigest(seal.Request) != seal.RequestSHA256 {
		return false
	}
	historical, err := ParseMaintenanceRequest(seal.Request, seal.RecordedAt)
	if err != nil || historical.SHA256() != s.request.SHA256() ||
		(historical.review.Action != "stop" && historical.review.Action != "restart") {
		return false
	}
	expected, ok := s.stoppedRecords()
	if !ok || len(expected) != len(seal.Records) {
		return false
	}
	for name, digest := range expected {
		if seal.Records[name] != digest {
			return false
		}
	}
	var last maintenanceEngineStopOutcomeRecord
	return decodeAutomationRecord(s.engineStopFiles[1][2].data, &last) && !seal.RecordedAt.Before(last.RecordedAt)
}

func (s *maintenanceSession) draftStopSeal(bootID string, at time.Time) (maintenanceStopSeal, error) {
	if s == nil || s.stopSealFile != nil || s.checkJournal() != nil {
		return maintenanceStopSeal{}, ErrMaintenanceRequest
	}
	records, ok := s.stoppedRecords()
	request, err := json.Marshal(s.request.request)
	seal := maintenanceStopSeal{"HostMaintenanceStopCompletedV1", s.intent.OperationID,
		s.intent.AuthorizationSHA256, s.engineFiles.SHA256(), bootID, request, s.request.SHA256(), records, at}
	if !ok || err != nil || !s.validStopSeal(seal) {
		return maintenanceStopSeal{}, ErrMaintenanceRequest
	}
	return seal, nil
}

func (s *maintenanceSession) checkStopSealJournal(dir *os.Root) error {
	if s.stopSealFile == nil {
		return nil
	}
	// Unlike a small stage receipt, this record includes the bounded canonical
	// maintenance request. Keep its larger limit local to the stop seal.
	file := s.stopSealFile
	if len(file.data) == 0 || len(file.data) > maxMaintenanceStopSealBytes {
		return ErrMaintenanceRequest
	}
	info, err := dir.Lstat(maintenanceStopSealName)
	if err != nil || !os.SameFile(info, file.identity) {
		return ErrMaintenanceRequest
	}
	raw, err := readEnrollmentFile(dir, maintenanceStopSealName, int64(len(file.data)))
	var seal maintenanceStopSeal
	if err != nil || !bytes.Equal(raw, file.data) || !decodeAutomationRecord(raw, &seal) || !s.validStopSeal(seal) {
		return ErrMaintenanceRequest
	}
	// Keep the embedded historical request byte-for-byte canonical.
	request, err := json.Marshal(s.request.request)
	if err != nil || !bytes.Equal(request, seal.Request) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) finishStoppedMaintenance(ctx context.Context) (string, error) {
	fail := func() (string, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return "", ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || ctx.Err() != nil || s.revalidate(ctx) != nil {
		return fail()
	}
	bootID, err := currentBootID()
	if err != nil {
		return fail()
	}
	s.mu.Lock()
	if s.failed || !s.engineStopAttempted || !s.serviceStopAttempted {
		s.mu.Unlock()
		return fail()
	}
	seal, err := s.draftStopSeal(bootID, walltime.Now())
	if err == nil {
		s.stopSealFile, err = s.writeMaintenanceStageFile(maintenanceStopSealName, seal)
	}
	if err == nil {
		err = s.checkJournal()
	}
	var digest string
	if err == nil {
		digest = maintenanceDigest(s.stopSealFile.data)
	}
	s.mu.Unlock()
	// A failed write or readback leaves the entire fence and any seal in place.
	// It does not authorize a retry or a new host session.
	if err != nil || s.revalidate(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	currentID, err := currentBootID()
	if err != nil || currentID != bootID {
		return fail()
	}
	return digest, nil
}
