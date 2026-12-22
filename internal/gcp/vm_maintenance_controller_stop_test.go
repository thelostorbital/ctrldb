// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func maintenanceStoppedServicesFixture(f maintenanceSessionFixture, now, until time.Time) hostoperation.MaintenanceServicesStopped {
	c := f.h.basis.boot.grant.Configuration()
	layout, _ := hostlayout.New(c.StackDirectory, c.DataMount)
	service := func(kind, suffix, prefix, signal, id string) hostdocker.ServiceStoppedReceipt {
		creation := hostdocker.ServiceCreationReceipt{Schema: prefix + "ServiceCreationV1", DaemonID: "example-daemon", ContainerID: strings.Repeat(id, 64), ServiceSHA256: strings.Repeat("b", 64), Name: layout.StackName() + suffix, ObservedAt: now.Add(-time.Hour)}
		running := hostdocker.ServiceRunningReceipt{Schema: prefix + "ServiceRunningV1", Creation: creation, ProviderCreatedAt: creation.ObservedAt, ProviderStartedAt: creation.ObservedAt, PID: 300, ObservedAt: now}
		intent := hostdocker.ServiceStopIntent{Schema: "HostServiceStopIntentV1", Service: kind, DaemonPID: 200, Running: running, Signal: signal, ExpiresAt: until}
		return hostdocker.ServiceStoppedReceipt{Schema: "HostServiceStoppedV1", Signal: hostdocker.ServiceStopSignalReceipt{Schema: "HostServiceStopSignalV1", Intent: intent, AcknowledgedAt: now}, ProviderFinishedAt: now, ObservedAt: now}
	}
	return hostoperation.MaintenanceServicesStopped{Schema: "HostMaintenanceServicesStoppedV1", OperationID: f.approval.Scope().OperationID, ProviderBoundarySHA256: strings.Repeat("a", 64), PBM: service("pbm", "-pbm", "HostPBM", "SIGINT", "c"), MongoDB: service("mongodb", "-mongod", "HostMongo", "SIGTERM", "d"), ObservedAt: now}
}

func maintenanceStoppedEngineFixture(f maintenanceSessionFixture, now time.Time) hostoperation.MaintenanceEngineStopped {
	c := f.h.basis.boot.grant.Configuration()
	layout, _ := hostlayout.New(c.StackDirectory, c.DataMount)
	files, _ := host.RenderEngine(layout)
	units := []hostsystemd.StopReceipt{}
	for i, name := range []string{files.UnitName(), files.ContainerdUnitName()} {
		units = append(units, hostsystemd.StopReceipt{Schema: "HostUnitStopV1", EngineSHA256: files.SHA256(), Manager: ":1.2", Unit: name, OriginalPID: uint32(200 + i), OriginalInvocation: strings.Repeat(fmt.Sprint(i+1), 32), JobPath: fmt.Sprintf("/org/freedesktop/systemd1/job/%d", i+1), JobID: uint32(i + 1), Result: "done", StoppedVerified: true, ObservedAt: now})
	}
	return hostoperation.MaintenanceEngineStopped{Schema: "HostMaintenanceEngineStoppedV1", OperationID: f.approval.Scope().OperationID, JournalSHA256: strings.Repeat("e", 64), Units: units, ObservedAt: now}
}

func TestMaintenanceStopCommandsRequireCleanBoundReceipts(t *testing.T) {
	base := newMaintenanceSessionFixture(t)
	_ = base.manager.Stop(context.Background())
	for i, tt := range []struct {
		fault    string
		commands int32
		success  bool
	}{
		{"none", 10, true}, {"wrong stopped services", 8, false}, {"wrong stopped engine", 9, false}, {"canceled after services", 8, false}, {"missing recovery", 4, false},
	} {
		t.Run(tt.fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", i+600))
			var received atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			reads := maintenanceControllerReads{
				admission: func(context.Context) ([]byte, error) {
					return json.Marshal(struct {
						Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
						ValidUntil                                                  time.Time
					}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(time.Minute)})
				},
				during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					return duringOriginalVMMaintenanceSession(ctx, f.h, f.access, public, signed, f.clock, f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, tt.fault, &received), nil }), work)
				},
			}
			var leaked *maintenanceControllerSession
			result, err := duringOwnedOriginalVMMaintenanceSession(ctx, f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads, func(s *maintenanceControllerSession) error {
				leaked = s
				if err := s.begin(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.pausePITR(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.drainPITR(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.bridgePITR(s.requestUntil); err != nil {
					return err
				}
				if tt.fault == "missing recovery" {
					return s.stopServices(s.requestUntil)
				}
				pitr := maintenanceRecoveryPITRFixture(s)
				if err := s.recordPITRBytes(pitr, s.requestUntil); err != nil {
					return err
				}
				raw, _ := json.Marshal(pitr)
				now := f.clock()
				hash := strings.Repeat("c", 64)
				route := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: s.history.digest, InputSHA256: s.bridged.SHA256(), ByteReceiptSHA256: backupHash(raw), HomeRouteSHA256: hash, SelectedPairsSHA256: hash, VerifiedPairsSHA256: hash, Objects: s.bridged.Window.Chunks + 3, DownloadedBytes: 1000, ObservedAt: now, CompletedAt: now, ValidUntil: pitr.ValidUntil}
				if err := s.recordRouteBytes(route, s.requestUntil); err != nil {
					return err
				}
				now = f.clock()
				provider := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: s.history.digest, ApprovalSHA256: s.approval.Scope().EnvelopeSHA256, RecoverySHA256: s.history.review.RecoverySHA256, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash, ComputeSHA256: hash, CostComparisonSHA256: hash, ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
				if err := s.recordProviderBoundary(provider, s.requestUntil); err != nil {
					return err
				}
				if err := s.stopServices(s.requestUntil); err != nil {
					return err
				}
				// The engine stop's own provider check (verifyProviderForEngineStop
				// in the restart flow).
				s.mu.Lock()
				engine := provider
				engine.ObservedAt, engine.CompletedAt = f.clock(), f.clock()
				engine.ValidUntil = engine.CompletedAt.Add(30 * time.Second)
				s.engineBoundary = &engine
				s.mu.Unlock()
				if tt.fault == "canceled after services" {
					cancel()
				}
				if err := s.stopEngine(s.requestUntil); err != nil {
					return err
				}
				return s.finishStoppedHost(s.requestUntil)
			})
			if (err == nil) != tt.success || (len(result) > 0) != tt.success || received.Load() != tt.commands {
				t.Fatal("unexpected stop outcome", err, received.Load(), len(result))
			}
			if leaked == nil || !leaked.failed {
				t.Fatal("session retained authority")
			}
			before := received.Load()
			if leaked.stopServices(f.clock()) == nil || leaked.stopEngine(f.clock()) == nil || leaked.finishStoppedHost(f.clock()) == nil || received.Load() != before {
				t.Fatal("closed session retried stop")
			}
		})
	}
}

func TestMaintenanceStopReceiptValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(time.Minute)
	layout, _ := hostlayout.New("/opt/ctrldb-example", "/var/lib/mongodb")
	files, _ := host.RenderEngine(layout)
	service := func(kind, prefix, suffix, id, signal string) hostdocker.ServiceStoppedReceipt {
		creation := hostdocker.ServiceCreationReceipt{Schema: prefix + "ServiceCreationV1", DaemonID: "example-daemon", ContainerID: strings.Repeat(id, 64), ServiceSHA256: strings.Repeat("b", 64), Name: layout.StackName() + suffix, ObservedAt: now.Add(-time.Hour)}
		running := hostdocker.ServiceRunningReceipt{Schema: prefix + "ServiceRunningV1", Creation: creation, ProviderCreatedAt: creation.ObservedAt, ProviderStartedAt: creation.ObservedAt, PID: 300, ObservedAt: now}
		return hostdocker.ServiceStoppedReceipt{Schema: "HostServiceStoppedV1", Signal: hostdocker.ServiceStopSignalReceipt{Schema: "HostServiceStopSignalV1", Intent: hostdocker.ServiceStopIntent{Schema: "HostServiceStopIntentV1", Service: kind, DaemonPID: 200, Running: running, Signal: signal, ExpiresAt: until}, AcknowledgedAt: now}, ProviderFinishedAt: now, ObservedAt: now}
	}
	original := hostoperation.MaintenanceServicesStopped{Schema: "HostMaintenanceServicesStoppedV1", OperationID: "op-example", ProviderBoundarySHA256: strings.Repeat("a", 64), PBM: service("pbm", "HostPBM", "-pbm", "c", "SIGINT"), MongoDB: service("mongodb", "HostMongo", "-mongod", "d", "SIGTERM"), ObservedAt: now}
	valid := func(r hostoperation.MaintenanceServicesStopped) bool {
		return validMaintenanceServicesStopped(r, original.OperationID, original.ProviderBoundarySHA256, layout.StackName(), now, now, now.Add(time.Second), until)
	}
	if !valid(original) {
		t.Fatal("valid service receipt rejected")
	}
	// The provider check admits the signals; the clean-exit capability may
	// outlive it (owner decision 2026-12-20). A signal acknowledged at or
	// after the check's end is refused.
	if validMaintenanceServicesStopped(original, original.OperationID, original.ProviderBoundarySHA256, layout.StackName(), now, now, now, until) {
		t.Fatal("signal after the provider check accepted")
	}
	// Only PBM's signal needs the provider check; MongoDB's follows PBM's
	// clean exit and may be acknowledged after it, before the exit deadline
	// (owner decision 2026-12-22, after live attempts 176 and 177).
	later := original
	at := now.Add(2 * time.Second)
	later.MongoDB.Signal.AcknowledgedAt, later.MongoDB.ProviderFinishedAt, later.MongoDB.ObservedAt, later.ObservedAt = at, at, at, at
	if !validMaintenanceServicesStopped(later, original.OperationID, original.ProviderBoundarySHA256, layout.StackName(), now, at, now.Add(time.Second), until) {
		t.Fatal("MongoDB signal after the provider check refused")
	}
	if validMaintenanceServicesStopped(later, original.OperationID, original.ProviderBoundarySHA256, layout.StackName(), now, at, now.Add(time.Second), at) {
		t.Fatal("MongoDB signal at the exit deadline accepted")
	}
	pbmLate := later
	pbmLate.PBM.Signal.AcknowledgedAt, pbmLate.PBM.ProviderFinishedAt, pbmLate.PBM.ObservedAt = at, at, at
	if validMaintenanceServicesStopped(pbmLate, original.OperationID, original.ProviderBoundarySHA256, layout.StackName(), now, at, now.Add(time.Second), until) {
		t.Fatal("PBM signal after the provider check accepted")
	}
	for _, mutate := range []func(*hostoperation.MaintenanceServicesStopped){
		func(r *hostoperation.MaintenanceServicesStopped) { r.OperationID = "foreign" },
		func(r *hostoperation.MaintenanceServicesStopped) { r.MongoDB.Signal.Intent.Signal = "SIGKILL" },
		func(r *hostoperation.MaintenanceServicesStopped) {
			r.PBM.Signal.Intent.Running.Creation.Name = "foreign"
		},
		func(r *hostoperation.MaintenanceServicesStopped) {
			r.PBM.Signal.Intent.Running.Creation.ContainerID = r.MongoDB.Signal.Intent.Running.Creation.ContainerID
		},
		func(r *hostoperation.MaintenanceServicesStopped) { r.MongoDB.Signal.Intent.DaemonPID++ },
		func(r *hostoperation.MaintenanceServicesStopped) { r.MongoDB.Signal.Intent.ExpiresAt = now },
		func(r *hostoperation.MaintenanceServicesStopped) {
			r.MongoDB.ProviderFinishedAt = now.Add(-time.Second)
		},
	} {
		r := original
		mutate(&r)
		if valid(r) {
			t.Fatal("invalid service receipt accepted")
		}
	}
	units := []hostsystemd.StopReceipt{}
	for i, name := range []string{files.UnitName(), files.ContainerdUnitName()} {
		units = append(units, hostsystemd.StopReceipt{Schema: "HostUnitStopV1", EngineSHA256: files.SHA256(), Manager: ":1.2", Unit: name, OriginalPID: uint32(200 + i), OriginalInvocation: strings.Repeat("1", 32), JobPath: fmt.Sprintf("/org/freedesktop/systemd1/job/%d", i+1), JobID: uint32(i + 1), Result: "done", StoppedVerified: true, ObservedAt: now})
	}
	engine := hostoperation.MaintenanceEngineStopped{Schema: "HostMaintenanceEngineStoppedV1", OperationID: original.OperationID, JournalSHA256: strings.Repeat("a", 64), Units: units, ObservedAt: now}
	validEngine := func(r hostoperation.MaintenanceEngineStopped) bool {
		return validMaintenanceEngineStopped(r, original.OperationID, files, original, now, now, until)
	}
	if !validEngine(engine) {
		t.Fatal("valid engine receipt rejected")
	}
	for _, mutate := range []func(*hostoperation.MaintenanceEngineStopped){
		func(r *hostoperation.MaintenanceEngineStopped) { r.Units[1].StoppedVerified = false },
		func(r *hostoperation.MaintenanceEngineStopped) { r.Units[0].OriginalPID++ },
		func(r *hostoperation.MaintenanceEngineStopped) { r.Units[1].Unit = r.Units[0].Unit },
		func(r *hostoperation.MaintenanceEngineStopped) { r.Units[0].JobPath = "/foreign" },
		func(r *hostoperation.MaintenanceEngineStopped) { r.Units[0].EngineSHA256 = strings.Repeat("f", 64) },
		func(r *hostoperation.MaintenanceEngineStopped) { r.ObservedAt = now.Add(time.Second) },
	} {
		r := engine
		r.Units = append([]hostsystemd.StopReceipt(nil), engine.Units...)
		mutate(&r)
		if validEngine(r) {
			t.Fatal("invalid engine receipt accepted")
		}
	}
	var missing *maintenanceControllerSession
	if missing.stopServices(until) == nil || missing.stopEngine(until) == nil || missing.finishStoppedHost(until) == nil {
		t.Fatal("nil session accepted")
	}
}
