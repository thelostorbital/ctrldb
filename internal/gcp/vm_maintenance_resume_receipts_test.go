// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func TestMaintenanceResumeReceiptBindings(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	now := time.Now().UTC().Truncate(time.Second)
	started, deadline := now.Add(-time.Second), now.Add(time.Minute)
	c := f.h.basis.boot.grant.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	begun := hostoperation.MaintenanceResumeBegun{
		Schema: "HostMaintenanceResumeBegunV1", OperationID: f.h.review.OperationID,
		BootID: "11111111-1111-1111-1111-111111111111", StoppedBootID: "22222222-2222-2222-2222-222222222222",
		AuthorizationSHA256: f.h.basis.boot.grant.SHA256(), RequestSHA256: strings.Repeat("a", 64),
		StopSealSHA256: strings.Repeat("b", 64), IntentSHA256: strings.Repeat("c", 64),
	}
	if !validMaintenanceResumeBegun(begun, begun.OperationID, begun.RequestSHA256, begun.AuthorizationSHA256) {
		t.Fatal("valid begun rejected")
	}
	for name, mutate := range map[string]func(*hostoperation.MaintenanceResumeBegun){
		"same boot":      func(r *hostoperation.MaintenanceResumeBegun) { r.BootID = r.StoppedBootID },
		"zero boot":      func(r *hostoperation.MaintenanceResumeBegun) { r.BootID = "00000000-0000-0000-0000-000000000000" },
		"malformed boot": func(r *hostoperation.MaintenanceResumeBegun) { r.BootID = "1111111-11111-1111-1111-111111111111" },
		"authorization":  func(r *hostoperation.MaintenanceResumeBegun) { r.AuthorizationSHA256 = strings.Repeat("f", 64) },
		"request":        func(r *hostoperation.MaintenanceResumeBegun) { r.RequestSHA256 = strings.Repeat("f", 64) },
		"operation":      func(r *hostoperation.MaintenanceResumeBegun) { r.OperationID = "foreign" },
		"seal":           func(r *hostoperation.MaintenanceResumeBegun) { r.StopSealSHA256 = strings.Repeat("0", 64) },
		"intent":         func(r *hostoperation.MaintenanceResumeBegun) { r.IntentSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			r := begun
			mutate(&r)
			if validMaintenanceResumeBegun(r, begun.OperationID, begun.RequestSHA256, begun.AuthorizationSHA256) {
				t.Fatal("invalid begun accepted")
			}
		})
	}
	stoppedEngine := maintenanceStoppedEngineFixture(f, started.Add(-time.Minute))
	stoppedServices := maintenanceStoppedServicesFixture(f, started.Add(-time.Minute), started.Add(-time.Second))
	engine := hostoperation.MaintenanceEngineResumed{
		Schema: "HostMaintenanceEngineResumedV1", OperationID: begun.OperationID, BootID: begun.BootID,
		AuthorizationSHA256: begun.AuthorizationSHA256, EngineSHA256: files.SHA256(), BootJournalSHA256: strings.Repeat("d", 64), ObservedAt: now,
	}
	for index, unit := range []string{files.ContainerdUnitName(), files.UnitName()} {
		path := "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("-", "_2d", ".", "_2e", "_", "_5f").Replace(unit)
		engine.Loaded = append(engine.Loaded, hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: files.SHA256(), Manager: ":1.2", Unit: unit, ObjectPath: path, Referenced: true, SettingsVerified: true, ObservedAt: started})
		engine.Started = append(engine.Started, hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: files.SHA256(), Manager: ":1.2", Unit: unit,
			JobPath: fmt.Sprintf("/org/freedesktop/systemd1/job/%d", index+3), JobID: uint32(index + 3), Result: "done", RunningVerified: true,
			MainPID: uint32(400 + index), InvocationID: strings.Repeat(fmt.Sprint(index+3), 32), ObservedAt: now})
	}
	if !validMaintenanceEngineResumed(engine, begun, files, stoppedEngine, started, now, deadline) {
		t.Fatal("valid engine rejected")
	}
	for name, mutate := range map[string]func(*hostoperation.MaintenanceEngineResumed){
		"boot":                func(r *hostoperation.MaintenanceEngineResumed) { r.BootID = begun.StoppedBootID },
		"authorization":       func(r *hostoperation.MaintenanceEngineResumed) { r.AuthorizationSHA256 = strings.Repeat("f", 64) },
		"engine":              func(r *hostoperation.MaintenanceEngineResumed) { r.EngineSHA256 = strings.Repeat("f", 64) },
		"journal":             func(r *hostoperation.MaintenanceEngineResumed) { r.BootJournalSHA256 = "" },
		"missing load":        func(r *hostoperation.MaintenanceEngineResumed) { r.Loaded = r.Loaded[:1] },
		"unverified settings": func(r *hostoperation.MaintenanceEngineResumed) { r.Loaded[0].SettingsVerified = false },
		"foreign manager":     func(r *hostoperation.MaintenanceEngineResumed) { r.Started[1].Manager = ":1.8" },
		"reversed order": func(r *hostoperation.MaintenanceEngineResumed) {
			r.Started[0], r.Started[1] = r.Started[1], r.Started[0]
		},
		"old invocation": func(r *hostoperation.MaintenanceEngineResumed) {
			r.Started[0].InvocationID = stoppedEngine.Units[1].OriginalInvocation
		},
		"job path":           func(r *hostoperation.MaintenanceEngineResumed) { r.Started[0].JobPath = "/foreign" },
		"unverified running": func(r *hostoperation.MaintenanceEngineResumed) { r.Started[0].RunningVerified = false },
		"future":             func(r *hostoperation.MaintenanceEngineResumed) { r.Started[0].ObservedAt = now.Add(time.Second) },
		"same pid":           func(r *hostoperation.MaintenanceEngineResumed) { r.Started[0].MainPID = r.Started[1].MainPID },
	} {
		t.Run("engine "+name, func(t *testing.T) {
			raw, _ := json.Marshal(engine)
			var r hostoperation.MaintenanceEngineResumed
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("fixture")
			}
			mutate(&r)
			if validMaintenanceEngineResumed(r, begun, files, stoppedEngine, started, now, deadline) {
				t.Fatal("invalid engine accepted")
			}
		})
	}
	var services [2]hostdocker.ServiceResumedReceipt
	for index, prior := range []hostdocker.ServiceStoppedReceipt{stoppedServices.MongoDB, stoppedServices.PBM} {
		at := now.Add(time.Duration(index) * time.Second)
		intent := hostdocker.ServiceResumeIntent{Schema: "HostServiceResumeIntentV1", Stopped: prior, DaemonPID: engine.Started[1].MainPID, ObservedAt: at, ExpiresAt: deadline}
		ack := hostdocker.ServiceResumeReceipt{Schema: "HostServiceResumeV1", Intent: intent, AcknowledgedAt: at}
		running := prior.Signal.Intent.Running
		running.PID, running.ProviderStartedAt, running.ObservedAt = 500+index, at, at
		services[index] = hostdocker.ServiceResumedReceipt{Schema: "HostServiceResumedV1", Start: ack, Running: running}
	}
	observed := now.Add(time.Second)
	if !validMaintenanceServicesResumed(services, engine, stoppedServices, now, observed, deadline) {
		t.Fatal("valid services rejected")
	}
	for name, mutate := range map[string]func(*[2]hostdocker.ServiceResumedReceipt){
		"recreated": func(r *[2]hostdocker.ServiceResumedReceipt) {
			r[0].Running.Creation.ContainerID = strings.Repeat("f", 64)
		},
		"wrong original stop": func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Start.Intent.Stopped = stoppedServices.PBM },
		"wrong daemon":        func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Start.Intent.DaemonPID++ },
		"wrong creation time": func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Running.ProviderCreatedAt = now },
		"reversed services":   func(r *[2]hostdocker.ServiceResumedReceipt) { r[0], r[1] = r[1], r[0] },
		"before intent":       func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Running.ProviderStartedAt = now.Add(-time.Second) },
		"late ack":            func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Start.AcknowledgedAt = observed.Add(time.Second) },
		"future observation":  func(r *[2]hostdocker.ServiceResumedReceipt) { r[1].Running.ObservedAt = observed.Add(time.Second) },
		"expired":             func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Start.Intent.ExpiresAt = observed },
		"long deadline":       func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Start.Intent.ExpiresAt = deadline.Add(time.Second) },
		"same pid":            func(r *[2]hostdocker.ServiceResumedReceipt) { r[0].Running.PID = r[1].Running.PID },
	} {
		t.Run("services "+name, func(t *testing.T) {
			r := services
			mutate(&r)
			if validMaintenanceServicesResumed(r, engine, stoppedServices, now, observed, deadline) {
				t.Fatal("invalid service accepted")
			}
		})
	}
}
