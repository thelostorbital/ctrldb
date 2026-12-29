// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// This peer provides data, not native Linux effects. The test exercises the
// real ownership, power journal, SSH, signed commands and receipt controllers.
func maintenanceRecoveryReceiptPeer(f maintenanceSessionFixture, parent *maintenanceControllerSession, fault string) func(hostoperation.MaintenanceCommand) (any, error) {
	var begun hostoperation.MaintenanceResumeBegun
	var engine hostoperation.MaintenanceEngineResumed
	return func(command hostoperation.MaintenanceCommand) (any, error) {
		now := f.clock()
		switch command.Kind {
		case "refresh":
			hash := strings.Repeat("c", 64)
			if fault == "bad refresh acknowledgement" {
				hash = strings.Repeat("0", 64)
			}
			return struct {
				SHA256 string `json:"sha256"`
			}{hash}, nil
		case "resume-begin":
			begun = hostoperation.MaintenanceResumeBegun{Schema: "HostMaintenanceResumeBegunV1", OperationID: command.OperationID,
				BootID: "11111111-1111-1111-1111-111111111111", StoppedBootID: "22222222-2222-2222-2222-222222222222",
				AuthorizationSHA256: f.h.basis.boot.grant.SHA256(), RequestSHA256: command.RequestSHA256,
				StopSealSHA256: strings.Repeat("a", 64), IntentSHA256: strings.Repeat("b", 64)}
			return begun, nil
		case "resume-engine":
			c := f.h.basis.boot.grant.Configuration()
			layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
			if err != nil {
				return nil, err
			}
			files, err := host.RenderEngine(layout)
			if err != nil {
				return nil, err
			}
			engine = hostoperation.MaintenanceEngineResumed{Schema: "HostMaintenanceEngineResumedV1", OperationID: command.OperationID,
				BootID: begun.BootID, AuthorizationSHA256: begun.AuthorizationSHA256, EngineSHA256: files.SHA256(),
				BootJournalSHA256: strings.Repeat("d", 64), ObservedAt: now}
			for index, unit := range []string{files.ContainerdUnitName(), files.UnitName()} {
				path := "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("-", "_2d", ".", "_2e", "_", "_5f").Replace(unit)
				engine.Loaded = append(engine.Loaded, hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: files.SHA256(), Manager: ":1.2",
					Unit: unit, ObjectPath: path, Referenced: true, SettingsVerified: true, ObservedAt: now})
				engine.Started = append(engine.Started, hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: files.SHA256(),
					Manager: ":1.2", Unit: unit, JobPath: fmt.Sprintf("/org/freedesktop/systemd1/job/%d", index+3), JobID: uint32(index + 3),
					Result: "done", RunningVerified: true, MainPID: uint32(400 + index), InvocationID: strings.Repeat(fmt.Sprint(index+3), 32), ObservedAt: now})
			}
			if fault == "foreign engine" {
				engine.AuthorizationSHA256 = strings.Repeat("f", 64)
			}
			return engine, nil
		case "resume-services":
			var services [2]hostdocker.ServiceResumedReceipt
			for index, stopped := range []hostdocker.ServiceStoppedReceipt{parent.servicesStopped.MongoDB, parent.servicesStopped.PBM} {
				intent := hostdocker.ServiceResumeIntent{Schema: "HostServiceResumeIntentV1", Stopped: stopped,
					DaemonPID: engine.Started[1].MainPID, ObservedAt: now, ExpiresAt: command.ValidUntil.Truncate(time.Second)}
				ack := hostdocker.ServiceResumeReceipt{Schema: "HostServiceResumeV1", Intent: intent, AcknowledgedAt: now}
				running := stopped.Signal.Intent.Running
				running.ProviderStartedAt, running.ObservedAt, running.PID = now, now, 500+index
				services[index] = hostdocker.ServiceResumedReceipt{Schema: "HostServiceResumedV1", Start: ack, Running: running}
			}
			if fault == "recreated service" {
				services[0].Running.Creation.ContainerID = strings.Repeat("f", 64)
			}
			if fault == "old daemon" {
				services[0].Start.Intent.DaemonPID = engine.Started[1].MainPID - 10
			}
			return services, nil
		case "resume-health":
			p := *parent.drained
			p.ObservedAt, p.Paused.Storage.ObservedAt = now, now
			p.Paused.Storage.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix())}
			p.Window.ObservedAt, p.Window.Backup.ObservedAt = now, now
			p.Window.ClusterTime = p.Paused.Storage.ClusterTime
			input := *parent.bridged
			input.Window = p.Window
			input.Bridge.ObservedAt, input.Bridge.Backup.ObservedAt = now, now
			r := hostoperation.MaintenanceResumeHealth{Schema: "HostMaintenanceResumeHealthV1",
				OperationID: command.OperationID, BootID: begun.BootID, RequestSHA256: command.RequestSHA256,
				StopSealSHA256: begun.StopSealSHA256, Paused: p, RecoveryInput: input, RecordedAt: now,
				Health: hostoperation.DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: begun.AuthorizationSHA256,
					PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true,
					ObservedAt: now, EffectiveTLSExpiresAt: f.access.ExpiresAt}}
			if fault == "foreign health" {
				r.RecoveryInput.Bridge.MetadataSHA256 = strings.Repeat("a", 64)
			}
			return r, nil
		default:
			return nil, fmt.Errorf("unexpected recovery command %s", command.Kind)
		}
	}
}

func TestMaintenanceRecoveryTransportRetainsOriginalServicesAndHealth(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	cases := []struct {
		fault    string
		commands int32
	}{
		{"partial healthy recovery", 4}, {"foreign engine", 2}, {"recreated service", 3}, {"old daemon", 3},
		{"foreign health", 4}, {"lost resume-health reply", 4},
		{"refreshed healthy recovery", 5}, {"bad refresh acknowledgement", 2},
	}
	for index, tt := range cases {
		t.Run(tt.fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", 1300+index))
			var received atomic.Int32
			var escaped *maintenanceResumeController
			healthy := false
			_, err := duringStoppedPowerFixture(t, context.Background(), f, true, func(parent *maintenanceControllerSession) error {
				power := maintenanceResumePowerIO(f)
				for index, action := range []string{"stop", "start"} {
					requestID := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[index]
					if err := parent.changePower(action, requestID, parent.providerBoundary.ValidUntil, power); err != nil {
						return err
					}
				}
				respond := maintenanceRecoveryReceiptPeer(f, parent, tt.fault)
				return parent.duringRecovery(f.owner, f.access, func(ctx context.Context, public ed25519.PublicKey, signed []byte,
					work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					return duringOriginalVMMaintenanceResumeSession(ctx, f.h, f.access, public, signed, f.clock,
						f.reads(func(context.Context) (net.Conn, error) {
							return maintenanceRecoveryBeginSSH(t, f, tt.fault, &received, respond), nil
						}), work)
				}, func(child *maintenanceResumeController) error {
					escaped = child
					if err := child.begin(child.requestUntil); err != nil {
						return err
					}
					if tt.fault == "refreshed healthy recovery" || tt.fault == "bad refresh acknowledgement" {
						previous := child.request.SHA256()
						if _, err := f.manager.RenewNow(child.ctx); err != nil {
							return err
						}
						signed, err := f.owner.SignedVMMaintenanceHostRequest(child.ctx, f.approval, f.key, f.h.basis.boot.grant.SessionKeySHA256())
						if err != nil {
							return err
						}
						if err := child.refresh(signed, child.requestUntil); err != nil {
							return err
						}
						if child.request.SHA256() == previous || len(child.refreshDigests) != 1 || child.refreshDigests[0] != strings.Repeat("c", 64) {
							return errors.New("refresh did not retain request continuity and acknowledgement")
						}
					}
					for _, command := range []func(time.Time) error{child.startEngine, child.resumeServices} {
						if err := command(child.requestUntil); err != nil {
							return err
						}
					}
					if _, err := child.observeHealth(child.requestUntil); err != nil {
						return err
					}
					healthy = child.health != nil && child.services != nil && child.engine != nil
					return errors.New("checkpoint before independent recovery byte verification")
				})
			})
			wantHealthy := tt.fault == "partial healthy recovery" || tt.fault == "refreshed healthy recovery"
			if err == nil || escaped == nil || !escaped.failed || received.Load() != tt.commands || healthy != wantHealthy {
				t.Fatal("unexpected recovery transport result", tt.fault, err, received.Load(), healthy)
			}
			for sequence := int32(1); sequence <= tt.commands; sequence++ {
				name := fmt.Sprintf("command-%06d", sequence)
				if len(escaped.journal.records[name+"-intent"].data) == 0 || len(escaped.journal.records[name+"-outcome"].data) == 0 {
					t.Fatal("missing durable intent or outcome", name)
				}
				var outcome struct{ Succeeded bool }
				if json.Unmarshal(escaped.journal.records[name+"-outcome"].data, &outcome) != nil ||
					outcome.Succeeded != (sequence < tt.commands || wantHealthy) {
					t.Fatal("incorrect acknowledged outcome", name)
				}
				_, recorded := escaped.journal.records[name+"-receipt"]
				if recorded == (sequence == tt.commands && tt.fault == "lost resume-health reply") {
					t.Fatal("incorrect forensic receipt presence", name)
				}
			}
			if escaped.resumeServices(f.clock().Add(time.Second)) == nil || received.Load() != tt.commands ||
				escaped.terminalValidated || escaped.controllerCompleted {
				t.Fatal("partial recovery retried or reported complete")
			}
		})
	}
}
