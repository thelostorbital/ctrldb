// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func resumeServiceEvidenceFixture(t *testing.T) (hostdocker.ServiceResumeIntent, hostdocker.ServiceResumeReceipt, hostdocker.ServiceResumedReceipt) {
	t.Helper()
	s, _, _, _ := stoppedSealFixture(t)
	var old maintenanceServiceStoppedRecord
	if !decodeAutomationRecord(s.serviceStopFiles[1][2].data, &old) {
		t.Fatal("stop fixture")
	}
	at := time.Now().UTC().Add(-time.Second)
	intent := hostdocker.ServiceResumeIntent{Schema: "HostServiceResumeIntentV1", Stopped: old.Receipt,
		DaemonPID: 42, ObservedAt: at, ExpiresAt: at.Add(time.Minute).Truncate(time.Second)}
	ack := hostdocker.ServiceResumeReceipt{Schema: "HostServiceResumeV1", Intent: intent, AcknowledgedAt: at.Add(time.Millisecond)}
	running := old.Receipt.Signal.Intent.Running
	running.PID, running.ProviderStartedAt, running.ObservedAt = 456, at.Add(time.Microsecond), at.Add(2*time.Millisecond)
	return intent, ack, hostdocker.ServiceResumedReceipt{Schema: "HostServiceResumedV1", Start: ack, Running: running}
}

func TestMaintenanceResumeServiceEvidenceRejectsChangedIncarnation(t *testing.T) {
	intent, ack, result := resumeServiceEvidenceFixture(t)
	if !validMaintenanceResumeAck(ack, intent) || !validMaintenanceResumed(result, ack) {
		t.Fatal("valid evidence refused")
	}
	for _, mutate := range []func(*hostdocker.ServiceResumedReceipt){
		func(r *hostdocker.ServiceResumedReceipt) { r.Schema = "unknown" },
		func(r *hostdocker.ServiceResumedReceipt) { r.Start.Intent.DaemonPID++ },
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.Creation.ContainerID = "foreign" },
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.Creation.ServiceSHA256 = "foreign" },
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.ProviderCreatedAt = time.Now().UTC() },
		func(r *hostdocker.ServiceResumedReceipt) {
			r.Running.ProviderStartedAt = intent.Stopped.ProviderFinishedAt
		},
		func(r *hostdocker.ServiceResumedReceipt) {
			r.Running.ProviderStartedAt = ack.AcknowledgedAt.Add(time.Nanosecond)
		},
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.ObservedAt = intent.ExpiresAt },
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.ObservedAt = intent.ObservedAt },
		func(r *hostdocker.ServiceResumedReceipt) { r.Running.PID = 0 },
	} {
		bad := result
		mutate(&bad)
		if validMaintenanceResumed(bad, ack) {
			t.Fatal("changed evidence accepted")
		}
	}
	bad := ack
	bad.AcknowledgedAt = intent.ObservedAt.Add(-time.Nanosecond)
	if validMaintenanceResumeAck(bad, intent) {
		t.Fatal("ack predates intent")
	}
}

func TestMaintenanceResumeServiceAcknowledgementPreservesForensicsOnly(t *testing.T) {
	root, j := resumeJournalFixture(t)
	intent, ack, result := resumeServiceEvidenceFixture(t)
	for _, step := range maintenanceResumeSteps[:2] {
		if j.append(context.Background(), step, struct{}{}, time.Now().UTC()) != nil {
			t.Fatal("prefix")
		}
	}
	if j.append(context.Background(), "mongo-intent", intent, time.Now().UTC()) != nil {
		t.Fatal("intent")
	}
	// No native custody: only a matching acknowledged outcome may be recorded.
	a := &maintenanceServiceResumeAuthority{session: &maintenanceResumeSession{journal: j}, index: 0, intent: &intent}
	if a.RecordServiceResume(context.Background(), ack) != nil || len(j.records) != 4 {
		t.Fatal("forensic ack")
	}
	if a.RecordServiceResume(context.Background(), ack) == nil {
		t.Fatal("duplicate ack")
	}
	if a.RecordServiceResumed(context.Background(), result) == nil || len(j.records) != 4 || noMaintenanceFence(root) {
		t.Fatal("forensic evidence authorized running or released fence")
	}
}

func TestMaintenanceResumeServicesRequireNativeCustody(t *testing.T) {
	root, j := resumeJournalFixture(t)
	s := &maintenanceResumeSession{root: root, journal: j}
	if got, err := s.resumeServices(context.Background()); err == nil || got != ([2]hostdocker.ServiceResumedReceipt{}) || !s.failed {
		t.Fatal("unadmitted recovery accepted")
	}
	intent, ack, result := resumeServiceEvidenceFixture(t)
	for _, index := range []int{-1, 0, 1, 2} {
		a := &maintenanceServiceResumeAuthority{session: s, index: index}
		if a.BeforeServiceResume(context.Background(), intent) == nil ||
			a.RevalidateServiceResume(context.Background(), intent) == nil ||
			a.RecordServiceResume(context.Background(), ack) == nil ||
			a.RecordServiceResumed(context.Background(), result) == nil {
			t.Fatal("unadmitted callback accepted", index)
		}
	}
	if len(j.records) != 0 || noMaintenanceFence(root) {
		t.Fatal("refusal changed journal or fence")
	}
}
