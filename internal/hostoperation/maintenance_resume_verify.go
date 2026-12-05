// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

// Historical verification only. Every prerequisite stage is checked at its recorded time
// against its actual request and independently supplied original resources.
// The return values contain evidence, never native custody or effect handles.
// The separate final completion record is not interpreted by this verifier.
func verifyMaintenanceResumeHistory(ctx context.Context, j *maintenanceResumeJournal, history *maintenanceResumeHistory,
	expected maintenanceResumeInputs, now time.Time) (BootStartResult, string, error) {
	fail := func() (BootStartResult, string, error) { return BootStartResult{}, "", ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || j == nil || j.revalidate() != nil ||
		(len(j.records) != 13 && len(j.records) != 14) || history == nil || history.stopped == nil ||
		history.stopped.stopSealFile == nil || history.stopped.services == nil ||
		expected.engine.SHA256() == "" || history.stopped.engineFiles.SHA256() != expected.engine.SHA256() ||
		history.stopped.services.mongo != expected.services.mongo || history.stopped.services.pbm != expected.services.pbm ||
		history.stopped.services.mongoRecipe.SHA256() != expected.services.mongoRecipe.SHA256() ||
		history.stopped.services.pbmRecipe.SHA256() != expected.services.pbmRecipe.SHA256() ||
		expected.services.revalidate(j.root) != nil || expected.backupBucket != history.stopped.backupBucket ||
		expected.backupPrefix != history.stopped.backupPrefix || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	records := make([]maintenanceResumeRecord, 13)
	requests := make([]ParsedMaintenanceRequest, 13)
	for index := range records {
		if !decodeAutomationRecord(j.records[index].data, &records[index]) || records[index].RecordedAt.After(now) {
			return fail()
		}
		request, err := j.requestAtStage(index)
		if err != nil {
			return fail()
		}
		requests[index] = request
	}
	var intent maintenanceResumeIntent
	if !decodeAutomationRecord(records[0].Payload, &intent) ||
		intent.Schema != "HostMaintenanceResumeIntentV1" || intent.AuthorizationSHA256 != history.seal.AuthorizationSHA256 ||
		intent.EngineSHA256 != expected.engine.SHA256() || intent.StopSealSHA256 != maintenanceDigest(history.stopped.stopSealFile.data) ||
		intent.RequestSHA256 != requests[0].SHA256() ||
		!history.current(ctx, requests[0], j.bootID, records[0].RecordedAt) {
		return fail()
	}
	// Pin and validate the actual completed new-boot journal, not just the
	// digest a resume record claims for it.
	parent, err := openBootRuns(j.root)
	if err != nil {
		return fail()
	}
	defer func() { _ = parent.Close() }()
	parentInfo, err := parent.Stat(".")
	if err != nil {
		return fail()
	}
	child, err := openBootRun(parent, j.bootID)
	if err != nil {
		return fail()
	}
	defer func() { _ = child.Close() }()
	childInfo, err := child.Stat(".")
	if err != nil {
		return fail()
	}
	steps, err := readBootSteps(child)
	if err != nil || verifyBootSteps(steps, j.bootID, intent.AuthorizationSHA256, expected.engine, now) != nil ||
		steps[0].ObservedAt.Before(records[0].RecordedAt) {
		return fail()
	}
	raw := make([][]byte, len(steps))
	identities := make([]os.FileInfo, len(steps))
	for index, step := range steps {
		raw[index], err = json.Marshal(step)
		if err != nil {
			return fail()
		}
		identities[index], err = child.Lstat(bootStepName(index))
		current, readErr := readEnrollmentFile(child, bootStepName(index), 8192)
		if err != nil || readErr != nil || !bytes.Equal(current, raw[index]) {
			return fail()
		}
	}
	prefix, err := json.Marshal(raw[:11])
	var engine maintenanceEngineResumed
	if err != nil || !decodeAutomationRecord(records[1].Payload, &engine) ||
		engine.Schema != "HostMaintenanceEngineResumedV1" || engine.OperationID != j.operation || engine.BootID != j.bootID ||
		engine.AuthorizationSHA256 != intent.AuthorizationSHA256 || engine.EngineSHA256 != expected.engine.SHA256() ||
		engine.BootJournalSHA256 != maintenanceDigest(prefix) || engine.ObservedAt != records[1].RecordedAt ||
		engine.ObservedAt.Before(steps[10].ObservedAt) ||
		!slices.Equal(engine.Loaded, []hostsystemd.LoadReceipt{*steps[2].Load, *steps[3].Load}) ||
		!slices.Equal(engine.Started, []hostsystemd.StartReceipt{*steps[7].Start, *steps[10].Start}) {
		return fail()
	}
	previous := engine.ObservedAt
	for index := range 2 {
		stage := 2 + 3*index
		var start hostdocker.ServiceResumeIntent
		var ack hostdocker.ServiceResumeReceipt
		var running hostdocker.ServiceResumedReceipt
		var stopped maintenanceServiceStoppedRecord
		file := history.stopped.serviceStopFiles[1-index][2]
		if file == nil || !decodeAutomationRecord(file.data, &stopped) ||
			!decodeAutomationRecord(records[stage].Payload, &start) ||
			!decodeAutomationRecord(records[stage+1].Payload, &ack) ||
			!decodeAutomationRecord(records[stage+2].Payload, &running) ||
			start.Schema != "HostServiceResumeIntentV1" || start.Stopped != stopped.Receipt ||
			start.DaemonPID <= 1 || uint64(start.DaemonPID) != uint64(engine.Started[1].MainPID) ||
			start.ExpiresAt != requests[stage].request.ValidUntil.Truncate(time.Second) ||
			!maintenanceEngineTime(start.ObservedAt) || start.ObservedAt.Before(previous) ||
			start.ObservedAt.After(records[stage].RecordedAt) || !records[stage].RecordedAt.Before(start.ExpiresAt) ||
			requests[stage+1].SHA256() != requests[stage].SHA256() || requests[stage+2].SHA256() != requests[stage].SHA256() ||
			!validMaintenanceResumeAck(ack, start) || ack.AcknowledgedAt.Before(records[stage].RecordedAt) ||
			ack.AcknowledgedAt.After(records[stage+1].RecordedAt) ||
			!validMaintenanceResumed(running, ack) || running.Running.ObservedAt.Before(records[stage+1].RecordedAt) ||
			running.Running.ObservedAt.After(records[stage+2].RecordedAt) ||
			!records[stage+2].RecordedAt.Before(start.ExpiresAt) {
			return fail()
		}
		previous = records[stage+2].RecordedAt
	}
	// A deliberately empty session is used only to share semantic validators.
	// It has no gate, native admission, clients or process capabilities.
	s := &maintenanceResumeSession{root: j.root, bootID: j.bootID, request: requests[8],
		history: history, expected: expected, journal: j}
	var health maintenanceResumeHealth
	if !decodeAutomationRecord(records[8].Payload, &health) || health.RecordedAt != records[8].RecordedAt ||
		!validHistoricalResumeHealth(s, health, previous) {
		return fail()
	}
	s.health = &health
	var pitr maintenanceResumePITRIntent
	var outcome maintenanceResumePITROutcome
	s.request = requests[9]
	if !decodeAutomationRecord(records[9].Payload, &pitr) || pitr.Schema != "HostMaintenancePITRResumeIntentV1" ||
		!s.validResumeRecovery(pitr.Recovery, records[9].RecordedAt) || pitr.Intent.Previous.Enabled ||
		!matchesResumedStorage(health.Paused.Paused.Storage, pitr.Intent.Previous.Storage, records[9].RecordedAt) ||
		pitr.Intent.Previous.Storage.ObservedAt.Before(pitr.Recovery.Boundary.CompletedAt) ||
		!decodeAutomationRecord(records[10].Payload, &outcome) || outcome.Schema != "HostMaintenancePITRResumedV1" ||
		outcome.IntentSHA256 != maintenanceDigest(j.records[9].data) || !validResumedPITR(pitr.Intent, outcome.State) ||
		outcome.State.Storage.ObservedAt.Before(records[9].RecordedAt) ||
		!databaseHealthFresh(outcome.State.Storage.ObservedAt, records[10].RecordedAt) ||
		requests[10].SHA256() != requests[9].SHA256() {
		return fail()
	}
	s.pitrAuthority = &maintenanceResumePITRAuthority{intent: &pitr.Intent}
	var recovered maintenanceRecoveredHealth
	s.request = requests[11]
	if !decodeAutomationRecord(records[11].Payload, &recovered) {
		return fail()
	}
	s.recovered = &recovered
	if !s.currentRecoveredHealth(records[11].RecordedAt) || recovered.Health.ObservedAt.Before(records[10].RecordedAt) {
		return fail()
	}
	var final maintenanceResumeCompletionHealth
	s.request = requests[12]
	if !decodeAutomationRecord(records[12].Payload, &final) {
		return fail()
	}
	s.completionHealth = &final
	allRequests, err := j.requests()
	if err != nil || allRequests[len(allRequests)-1].SHA256() != s.request.SHA256() ||
		!s.currentCompletionHealth(records[12].RecordedAt) || steps[11].Health == nil ||
		*steps[11].Health != final.Health.Health || steps[11].ObservedAt.Before(final.RecordedAt) ||
		!s.currentCompletionHealth(steps[12].ObservedAt) {
		return fail()
	}
	if len(j.records) == 14 {
		var completed maintenanceResumeRecord
		if !decodeAutomationRecord(j.records[13].data, &completed) || completed.RecordedAt.After(now) ||
			completed.RecordedAt.Before(steps[12].ObservedAt) || !s.currentCompletionHealth(completed.RecordedAt) {
			return fail()
		}
	}
	// Re-read all boot bytes and directory identities after semantic validation.
	latest, err := readBootSteps(child)
	if err != nil {
		return fail()
	}
	for index := range steps {
		decoded, marshalErr := json.Marshal(latest[index])
		current, err := readEnrollmentFile(child, bootStepName(index), 8192)
		info, statErr := child.Lstat(bootStepName(index))
		if marshalErr != nil || !bytes.Equal(decoded, raw[index]) || err != nil || statErr != nil ||
			!os.SameFile(identities[index], info) || !bytes.Equal(current, raw[index]) {
			return fail()
		}
	}
	parentAfter, err := j.root.Lstat(bootRunsDirectory)
	childAfter, childErr := parent.Lstat(j.bootID)
	if err != nil || childErr != nil || !os.SameFile(parentInfo, parentAfter) || !os.SameFile(childInfo, childAfter) ||
		j.revalidate() != nil || history.stopped.checkJournal() != nil || expected.services.revalidate(j.root) != nil ||
		ctx.Err() != nil {
		return fail()
	}
	allRaw, err := json.Marshal(raw)
	if err != nil {
		return fail()
	}
	return BootStartResult{"HostBootStartResultV1", j.bootID, intent.AuthorizationSHA256, expected.engine.SHA256(),
		slices.Clone(engine.Loaded), slices.Clone(engine.Started), final.Health.Health, steps[12].ObservedAt}, maintenanceDigest(allRaw), nil
}

func validHistoricalResumeHealth(s *maintenanceResumeSession, h maintenanceResumeHealth, after time.Time) bool {
	var drain maintenanceDrainRecord
	var bridge maintenanceBridgeRecord
	old := s.history.stopped
	if old.drainFile == nil || old.bridgeFile == nil ||
		!decodeAutomationRecord(old.drainFile.data, &drain) || !decodeAutomationRecord(old.bridgeFile.data, &bridge) ||
		h.Schema != "HostMaintenanceResumeHealthV1" || h.OperationID != s.request.review.OperationID ||
		h.BootID != s.bootID || h.RequestSHA256 != s.request.SHA256() ||
		h.StopSealSHA256 != maintenanceDigest(old.stopSealFile.data) || h.RecordedAt.Before(after) ||
		h.Health.Schema != "HostDatabaseHealthV1" || h.Health.AuthorizationSHA256 != old.intent.AuthorizationSHA256 ||
		!h.Health.PrimaryAvailable || !h.Health.PBMAgentAvailable || !h.Health.PBMStorageReachable || !h.Health.PBMStorageConfigured ||
		h.Health.ObservedAt.Before(after) || !databaseHealthFresh(h.Health.ObservedAt, h.RecordedAt) ||
		h.Health.EffectiveTLSExpiresAt.Location() != time.UTC || !h.RecordedAt.Before(h.Health.EffectiveTLSExpiresAt) ||
		h.Paused.ObservedAt.Before(h.Health.ObservedAt) || h.RecoveryInput.Bridge.ObservedAt.Before(h.Paused.ObservedAt) ||
		h.RecordedAt.Before(h.RecoveryInput.Bridge.ObservedAt) || h.RecoveryInput.Window != h.Paused.Window ||
		!samePausedRecovery(drain, h.Paused, drain.Observation.Window.ReplicaSet, h.RecordedAt) ||
		!sameResumeBridge(bridge.Input.Bridge, h.RecoveryInput.Bridge) ||
		!old.validBridgeInput(h.RecoveryInput, drain, h.RecordedAt) {
		return false
	}
	return true
}
