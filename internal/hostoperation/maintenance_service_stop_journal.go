// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

var maintenanceServiceStopNames = [2][3]string{
	{"service-pbm-stop.intent.json", "service-pbm-stop.signal.json", "service-pbm-stop.stopped.json"},
	{"service-mongo-stop.intent.json", "service-mongo-stop.signal.json", "service-mongo-stop.stopped.json"},
}

type maintenanceServiceStopIntentRecord struct {
	Schema                 string                       `json:"schema"`
	OperationID            string                       `json:"operationId"`
	RequestSHA256          string                       `json:"requestSHA256"`
	ProviderBoundarySHA256 string                       `json:"providerBoundarySHA256"`
	PreviousSHA256         string                       `json:"previousSHA256"`
	Intent                 hostdocker.ServiceStopIntent `json:"intent"`
	RecordedAt             time.Time                    `json:"recordedAt"`
}

type maintenanceServiceStopSignalRecord struct {
	Schema       string                              `json:"schema"`
	OperationID  string                              `json:"operationId"`
	IntentSHA256 string                              `json:"intentSHA256"`
	Receipt      hostdocker.ServiceStopSignalReceipt `json:"receipt"`
	RecordedAt   time.Time                           `json:"recordedAt"`
}

type maintenanceServiceStoppedRecord struct {
	Schema       string                           `json:"schema"`
	OperationID  string                           `json:"operationId"`
	SignalSHA256 string                           `json:"signalSHA256"`
	Receipt      hostdocker.ServiceStoppedReceipt `json:"receipt"`
	RecordedAt   time.Time                        `json:"recordedAt"`
}

func (s *maintenanceSession) expectedServiceStop(index int) (maintenanceService, string, string, string, bool) {
	if s == nil || s.services == nil {
		return maintenanceService{}, "", "", "", false
	}
	switch index {
	case 0:
		return s.services.pbm, "pbm", "SIGINT", "HostPBMServiceRunningV1", true
	case 1:
		return s.services.mongo, "mongodb", "SIGTERM", "HostMongoServiceRunningV1", true
	default:
		return maintenanceService{}, "", "", "", false
	}
}

func (s *maintenanceSession) serviceStopPrevious(index int) string {
	if s.providerBoundaryFile == nil {
		return ""
	}
	if index == 0 {
		return maintenanceDigest(s.providerBoundaryFile.data)
	}
	if index == 1 && s.serviceStopFiles[0][2] != nil {
		return maintenanceDigest(s.serviceStopFiles[0][2].data)
	}
	return ""
}

func (s *maintenanceSession) validServiceStopIntent(index int, record maintenanceServiceStopIntentRecord) bool {
	original, kind, signal, schema, ok := s.expectedServiceStop(index)
	if !ok || s.providerBoundaryFile == nil || record.Schema != "HostMaintenanceServiceStopIntentV1" || record.OperationID != s.intent.OperationID ||
		!s.journalHasRequest(record.RequestSHA256) || record.ProviderBoundarySHA256 != maintenanceDigest(s.providerBoundaryFile.data) ||
		record.PreviousSHA256 == "" || record.PreviousSHA256 != s.serviceStopPrevious(index) {
		return false
	}
	var provider maintenanceProviderBoundaryRecord
	if !decodeAutomationRecord(s.providerBoundaryFile.data, &provider) {
		return false
	}
	i, r := record.Intent, record.Intent.Running
	if i.Schema != "HostServiceStopIntentV1" || i.Service != kind || i.Signal != signal || i.DaemonPID <= 1 || i.DaemonPID > 0x7fffffff ||
		r.Schema != schema || r.Creation != original.creation || r.ProviderCreatedAt != original.started.ProviderCreatedAt ||
		r.ProviderStartedAt.IsZero() || r.ProviderStartedAt.Location() != time.UTC || r.ProviderStartedAt.Before(r.ProviderCreatedAt) ||
		r.PID <= 1 || r.PID > 0x7fffffff || r.ObservedAt.Location() != time.UTC || r.ObservedAt.Before(r.ProviderStartedAt) || r.ObservedAt.Before(provider.RecordedAt) ||
		i.ExpiresAt.Location() != time.UTC || i.ExpiresAt.Nanosecond() != 0 || i.ExpiresAt.After(provider.ValidUntil.Add(MaxMaintenanceServiceExitWait)) ||
		i.ExpiresAt.After(r.ObservedAt.Add(5*time.Minute)) ||
		record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC || record.RecordedAt.Before(r.ObservedAt) ||
		(index == 0 && !record.RecordedAt.Before(provider.ValidUntil)) ||
		record.RecordedAt.After(time.Now().UTC()) || !record.RecordedAt.Before(i.ExpiresAt) {
		return false
	}
	if index == 1 {
		var previous maintenanceServiceStoppedRecord
		if !decodeAutomationRecord(s.serviceStopFiles[0][2].data, &previous) || r.ObservedAt.Before(previous.RecordedAt) || i.DaemonPID != previous.Receipt.Signal.Intent.DaemonPID {
			return false
		}
	}
	return true
}

func validMaintenanceServiceSignal(record maintenanceServiceStopSignalRecord, intent maintenanceServiceStopIntentRecord, intentSHA string) bool {
	return record.Schema == "HostMaintenanceServiceStopSignalV1" && record.OperationID == intent.OperationID && record.IntentSHA256 == intentSHA &&
		record.Receipt.Schema == "HostServiceStopSignalV1" && record.Receipt.Intent == intent.Intent &&
		record.Receipt.AcknowledgedAt.Location() == time.UTC && !record.Receipt.AcknowledgedAt.Before(intent.RecordedAt) &&
		record.RecordedAt.Location() == time.UTC && !record.RecordedAt.Before(record.Receipt.AcknowledgedAt) && !record.RecordedAt.After(time.Now().UTC())
}

func validMaintenanceServiceStopped(record maintenanceServiceStoppedRecord, signal maintenanceServiceStopSignalRecord, signalSHA string) bool {
	r := record.Receipt
	return record.Schema == "HostMaintenanceServiceStoppedV1" && record.OperationID == signal.OperationID && record.SignalSHA256 == signalSHA &&
		r.Schema == "HostServiceStoppedV1" && r.Signal == signal.Receipt && r.ProviderFinishedAt.Location() == time.UTC &&
		!r.ProviderFinishedAt.Before(signal.Receipt.Intent.Running.ObservedAt) && r.ObservedAt.Location() == time.UTC &&
		!r.ObservedAt.Before(r.ProviderFinishedAt) && !r.ObservedAt.Before(signal.RecordedAt) && !r.ObservedAt.Before(signal.Receipt.AcknowledgedAt) && r.ObservedAt.Before(r.Signal.Intent.ExpiresAt) &&
		record.RecordedAt.Location() == time.UTC && !record.RecordedAt.Before(r.ObservedAt) && !record.RecordedAt.Before(signal.RecordedAt) && !record.RecordedAt.After(time.Now().UTC())
}

func (s *maintenanceSession) checkServiceStopJournal(dir *os.Root) error {
	for index, files := range s.serviceStopFiles {
		if files[0] == nil {
			if files[1] != nil || files[2] != nil {
				return ErrMaintenanceRequest
			}
			continue
		}
		raw, err := readPinnedMaintenanceStageFile(dir, maintenanceServiceStopNames[index][0], files[0])
		var intent maintenanceServiceStopIntentRecord
		if err != nil || !decodeAutomationRecord(raw, &intent) || !s.validServiceStopIntent(index, intent) {
			return ErrMaintenanceRequest
		}
		if files[1] == nil {
			if files[2] != nil {
				return ErrMaintenanceRequest
			}
			continue
		}
		raw, err = readPinnedMaintenanceStageFile(dir, maintenanceServiceStopNames[index][1], files[1])
		var signal maintenanceServiceStopSignalRecord
		if err != nil || !decodeAutomationRecord(raw, &signal) || !validMaintenanceServiceSignal(signal, intent, maintenanceDigest(files[0].data)) {
			return ErrMaintenanceRequest
		}
		if files[2] == nil {
			continue
		}
		raw, err = readPinnedMaintenanceStageFile(dir, maintenanceServiceStopNames[index][2], files[2])
		var stopped maintenanceServiceStoppedRecord
		if err != nil || !decodeAutomationRecord(raw, &stopped) || !validMaintenanceServiceStopped(stopped, signal, maintenanceDigest(files[1].data)) {
			return ErrMaintenanceRequest
		}
	}
	return nil
}
