// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceEngineStopIntentName = "engine-stop.intent.json"

var maintenanceEngineStopNames = [2][3]string{
	{"engine-dockerd-stop.intent.json", "engine-dockerd-stop.queued.json", "engine-dockerd-stop.completed.json"},
	{"engine-containerd-stop.intent.json", "engine-containerd-stop.queued.json", "engine-containerd-stop.completed.json"},
}
var maintenanceManagerPattern = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)
var maintenanceInvocationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type maintenanceEngineStopIntentRecord struct {
	Schema                 string    `json:"schema"`
	OperationID            string    `json:"operationId"`
	RequestSHA256          string    `json:"requestSHA256"`
	ProviderBoundarySHA256 string    `json:"providerBoundarySHA256"`
	ServicesSHA256         [2]string `json:"servicesSHA256"`
	EngineSHA256           string    `json:"engineSHA256"`
	Manager                string    `json:"manager"`
	Units                  [2]string `json:"units"`
	ExpiresAt              time.Time `json:"expiresAt"`
	RecordedAt             time.Time `json:"recordedAt"`
}
type maintenanceEngineStopUnitRecord struct {
	Schema         string    `json:"schema"`
	OperationID    string    `json:"operationId"`
	IntentSHA256   string    `json:"intentSHA256"`
	PreviousSHA256 string    `json:"previousSHA256"`
	Unit           string    `json:"unit"`
	PID            uint32    `json:"pid"`
	Invocation     string    `json:"invocation"`
	RecordedAt     time.Time `json:"recordedAt"`
}
type maintenanceEngineStopOutcomeRecord struct {
	Schema         string                  `json:"schema"`
	OperationID    string                  `json:"operationId"`
	PreviousSHA256 string                  `json:"previousSHA256"`
	Receipt        hostsystemd.StopReceipt `json:"receipt"`
	RecordedAt     time.Time               `json:"recordedAt"`
}

func (s *maintenanceSession) engineStopUnits() [2]string {
	return [2]string{s.engineFiles.UnitName(), s.engineFiles.ContainerdUnitName()}
}
func (s *maintenanceSession) validEngineStopIntent(r maintenanceEngineStopIntentRecord) bool {
	if s.engineFiles.SHA256() == "" || s.providerBoundaryFile == nil || r.Schema != "HostMaintenanceEngineStopIntentV1" || r.OperationID != s.intent.OperationID || !s.journalHasRequest(r.RequestSHA256) || r.ProviderBoundarySHA256 != maintenanceDigest(s.providerBoundaryFile.data) || r.EngineSHA256 != s.engineFiles.SHA256() || r.Units != s.engineStopUnits() || len(r.Manager) > 128 || !maintenanceManagerPattern.MatchString(r.Manager) || !maintenanceEngineTime(r.RecordedAt) || r.ExpiresAt.Location() != time.UTC || r.ExpiresAt.Nanosecond() != 0 || !r.RecordedAt.Before(r.ExpiresAt) {
		return false
	}
	// The engine stop has its own controller provider check and is bounded by
	// one signed request (at most MaintenanceRequestLifetime).
	if r.ExpiresAt.After(r.RecordedAt.Add(MaintenanceRequestLifetime)) {
		return false
	}
	for index, files := range s.serviceStopFiles {
		var stopped maintenanceServiceStoppedRecord
		if files[2] == nil || r.ServicesSHA256[index] != maintenanceDigest(files[2].data) || !decodeAutomationRecord(files[2].data, &stopped) || r.RecordedAt.Before(stopped.RecordedAt) {
			return false
		}
	}
	return true
}
func maintenanceEngineTime(at time.Time) bool {
	return !at.IsZero() && at.Location() == time.UTC && !at.After(walltime.Now())
}

func (s *maintenanceSession) validEngineStopUnit(index int, r maintenanceEngineStopUnitRecord, intent maintenanceEngineStopIntentRecord) bool {
	if index < 0 || index > 1 || s.engineStopIntentFile == nil || r.Schema != "HostMaintenanceEngineStopUnitIntentV1" || r.OperationID != s.intent.OperationID || r.IntentSHA256 != maintenanceDigest(s.engineStopIntentFile.data) || r.Unit != intent.Units[index] || r.PID <= 1 || r.PID > 0x7fffffff || !maintenanceInvocationPattern.MatchString(r.Invocation) || r.Invocation == "00000000000000000000000000000000" || !maintenanceEngineTime(r.RecordedAt) || r.RecordedAt.Before(intent.RecordedAt) || !r.RecordedAt.Before(intent.ExpiresAt) {
		return false
	}
	if index == 0 {
		var stopped maintenanceServiceStoppedRecord
		return s.serviceStopFiles[1][2] != nil && decodeAutomationRecord(s.serviceStopFiles[1][2].data, &stopped) && r.PID == stopped.Receipt.Signal.Intent.DaemonPID && r.PreviousSHA256 == r.IntentSHA256
	}
	var previous maintenanceEngineStopOutcomeRecord
	return s.engineStopFiles[0][2] != nil && r.PreviousSHA256 == maintenanceDigest(s.engineStopFiles[0][2].data) && decodeAutomationRecord(s.engineStopFiles[0][2].data, &previous) && previous.Receipt.Result == "done" && previous.Receipt.StoppedVerified && !r.RecordedAt.Before(previous.RecordedAt)
}

func validEngineStopQueued(r maintenanceEngineStopOutcomeRecord, unit maintenanceEngineStopUnitRecord, intent maintenanceEngineStopIntentRecord, previous string) bool {
	v := r.Receipt
	return r.Schema == "HostMaintenanceEngineStopQueuedV1" && r.OperationID == intent.OperationID && r.PreviousSHA256 == previous && v.Schema == "HostUnitStopV1" && v.EngineSHA256 == intent.EngineSHA256 && v.Manager == intent.Manager && v.Unit == unit.Unit && v.OriginalPID == unit.PID && v.OriginalInvocation == unit.Invocation && v.JobID != 0 && v.JobPath == "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(v.JobID), 10) && v.Result == "" && !v.StoppedVerified && maintenanceEngineTime(v.ObservedAt) && !v.ObservedAt.Before(unit.RecordedAt) && maintenanceEngineTime(r.RecordedAt) && !r.RecordedAt.Before(v.ObservedAt)
}
func validEngineStopCompleted(r, queued maintenanceEngineStopOutcomeRecord, previous string) bool {
	if r.Schema != "HostMaintenanceEngineStopCompletedV1" || r.OperationID != queued.OperationID || r.PreviousSHA256 != previous || !maintenanceEngineTime(r.RecordedAt) || !maintenanceEngineTime(r.Receipt.ObservedAt) || r.Receipt.ObservedAt.Before(queued.RecordedAt) || r.Receipt.ObservedAt.Before(queued.Receipt.ObservedAt) || r.RecordedAt.Before(r.Receipt.ObservedAt) || r.RecordedAt.Before(queued.RecordedAt) {
		return false
	}
	v := r.Receipt
	switch v.Result {
	case "done", "canceled", "timeout", "failed", "dependency", "skipped":
	default:
		return false
	}
	if v.StoppedVerified && v.Result != "done" {
		return false
	}
	v.Result, v.StoppedVerified, v.ObservedAt = "", false, queued.Receipt.ObservedAt
	return v == queued.Receipt
}

func (s *maintenanceSession) checkEngineStopJournal(dir *os.Root) error {
	if s.engineStopIntentFile == nil {
		for _, files := range s.engineStopFiles {
			for _, file := range files {
				if file != nil {
					return ErrMaintenanceRequest
				}
			}
		}
		return nil
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenanceEngineStopIntentName, s.engineStopIntentFile)
	var intent maintenanceEngineStopIntentRecord
	if err != nil || !decodeAutomationRecord(raw, &intent) || !s.validEngineStopIntent(intent) {
		return ErrMaintenanceRequest
	}
	for index, files := range s.engineStopFiles {
		if files[0] == nil {
			if files[1] != nil || files[2] != nil {
				return ErrMaintenanceRequest
			}
			continue
		}
		raw, err = readPinnedMaintenanceStageFile(dir, maintenanceEngineStopNames[index][0], files[0])
		var unit maintenanceEngineStopUnitRecord
		if err != nil || !decodeAutomationRecord(raw, &unit) || !s.validEngineStopUnit(index, unit, intent) {
			return ErrMaintenanceRequest
		}
		if files[1] == nil {
			if files[2] != nil {
				return ErrMaintenanceRequest
			}
			continue
		}
		raw, err = readPinnedMaintenanceStageFile(dir, maintenanceEngineStopNames[index][1], files[1])
		var queued maintenanceEngineStopOutcomeRecord
		if err != nil || !decodeAutomationRecord(raw, &queued) || !validEngineStopQueued(queued, unit, intent, maintenanceDigest(files[0].data)) {
			return ErrMaintenanceRequest
		}
		if files[2] == nil {
			continue
		}
		raw, err = readPinnedMaintenanceStageFile(dir, maintenanceEngineStopNames[index][2], files[2])
		var completed maintenanceEngineStopOutcomeRecord
		if err != nil || !decodeAutomationRecord(raw, &completed) || !validEngineStopCompleted(completed, queued, maintenanceDigest(files[1].data)) {
			return ErrMaintenanceRequest
		}
	}
	return nil
}
