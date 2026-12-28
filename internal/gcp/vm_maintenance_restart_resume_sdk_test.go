// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func TestPublicOriginalRestartCompletesThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "none")
}

func TestPublicOriginalRestartRejectsCorruptRecoveredDRThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "corrupt-recovered-dr")
}

// Wire observations retained by the synthetic host across its two SSH
// connections. No member is passed to production as a controller capability.
type maintenanceSDKRestartPeer struct {
	fault         string
	bytes         maintenanceRecoveryBytesSDKFixture
	input         hostoperation.PITRVerificationInput
	drained       hostmongo.PBMPITRDrainObservation
	services      hostoperation.MaintenanceServicesStopped
	stoppedEngine hostoperation.MaintenanceEngineStopped
	begun         hostoperation.MaintenanceResumeBegun
	engine        hostoperation.MaintenanceEngineResumed
	health        hostoperation.MaintenanceResumeHealth
	resumed       hostmongo.PBMPITRMaintenanceState
	recovered     hostoperation.MaintenanceRecoveredHealth
	completion    hostoperation.MaintenanceResumeCompletionHealth
	boot          hostoperation.BootStartResult
	refreshes     []string
	renewedAt     time.Time
	probes        int
}

func (p *maintenanceSDKRestartPeer) respond(t *testing.T, f maintenanceSessionFixture, c *ReadClient, path string, command hostoperation.MaintenanceCommand) (any, error) {
	now := f.clock()
	hash := func(value any) string { raw, _ := json.Marshal(value); return backupHash(raw) }
	switch command.Kind {
	case "resume-begin":
		if p.services.OperationID != command.OperationID || p.stoppedEngine.OperationID != command.OperationID || p.input.Completed.Name == "" {
			return nil, errors.New("resume lost original preparation")
		}
		p.begun = hostoperation.MaintenanceResumeBegun{Schema: "HostMaintenanceResumeBegunV1", OperationID: command.OperationID,
			BootID: "11111111-1111-1111-1111-111111111111", StoppedBootID: "22222222-2222-2222-2222-222222222222",
			AuthorizationSHA256: f.h.basis.boot.grant.SHA256(), RequestSHA256: command.RequestSHA256,
			StopSealSHA256: hash(p.stoppedEngine), IntentSHA256: hash(command)}
		return p.begun, nil
	case "resume-engine":
		config := f.h.basis.boot.grant.Configuration()
		layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
		if err != nil {
			return nil, err
		}
		files, err := host.RenderEngine(layout)
		if err != nil {
			return nil, err
		}
		p.engine = hostoperation.MaintenanceEngineResumed{Schema: "HostMaintenanceEngineResumedV1", OperationID: command.OperationID,
			BootID: p.begun.BootID, AuthorizationSHA256: p.begun.AuthorizationSHA256, EngineSHA256: files.SHA256(),
			BootJournalSHA256: hash(command), ObservedAt: now}
		for index, unit := range []string{files.ContainerdUnitName(), files.UnitName()} {
			object := "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("-", "_2d", ".", "_2e", "_", "_5f").Replace(unit)
			p.engine.Loaded = append(p.engine.Loaded, hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: files.SHA256(),
				Manager: ":1.2", Unit: unit, ObjectPath: object, Referenced: true, SettingsVerified: true, ObservedAt: now})
			p.engine.Started = append(p.engine.Started, hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: files.SHA256(),
				Manager: ":1.2", Unit: unit, JobPath: fmt.Sprintf("/org/freedesktop/systemd1/job/%d", index+3), JobID: uint32(index + 3),
				Result: "done", RunningVerified: true, MainPID: uint32(400 + index), InvocationID: strings.Repeat(fmt.Sprint(index+3), 32), ObservedAt: now})
		}
		return p.engine, nil
	case "resume-services":
		var services [2]hostdocker.ServiceResumedReceipt
		for index, stopped := range []hostdocker.ServiceStoppedReceipt{p.services.MongoDB, p.services.PBM} {
			intent := hostdocker.ServiceResumeIntent{Schema: "HostServiceResumeIntentV1", Stopped: stopped,
				DaemonPID: p.engine.Started[1].MainPID, ObservedAt: now, ExpiresAt: command.ValidUntil.Truncate(time.Second)}
			running := stopped.Signal.Intent.Running
			running.ProviderStartedAt, running.ObservedAt, running.PID = now, now, 500+index
			services[index] = hostdocker.ServiceResumedReceipt{Schema: "HostServiceResumedV1",
				Start: hostdocker.ServiceResumeReceipt{Schema: "HostServiceResumeV1", Intent: intent, AcknowledgedAt: now}, Running: running}
		}
		return services, nil
	case "resume-health":
		drained, input := p.drained, p.input
		drained.ObservedAt, drained.Paused.Storage.ObservedAt = now, now
		drained.Paused.Storage.ClusterTime = hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
		drained.Window.ObservedAt, drained.Window.Backup.ObservedAt = now, now
		drained.Window.ClusterTime = drained.Paused.Storage.ClusterTime
		input.Window = drained.Window
		input.Bridge.ObservedAt, input.Bridge.Backup.ObservedAt = now, now
		p.health = hostoperation.MaintenanceResumeHealth{Schema: "HostMaintenanceResumeHealthV1", OperationID: command.OperationID,
			BootID: p.begun.BootID, RequestSHA256: command.RequestSHA256, StopSealSHA256: p.begun.StopSealSHA256,
			Paused: drained, RecoveryInput: input, RecordedAt: now,
			Health: hostoperation.DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: p.begun.AuthorizationSHA256,
				PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true,
				ObservedAt: now, EffectiveTLSExpiresAt: now.Add(90 * 24 * time.Hour)}}
		// The database TLS certificate lasts months, unlike the short login
		// certificate, which at live speed has expired by the time the VM is back.
		return p.health, nil
	case "resume-pitr":
		var proof hostoperation.MaintenanceResumeRecovery
		if !canonicalGrowthRecord(command.Payload, &proof) || proof.HealthSHA256 != hash(p.health) ||
			proof.RequestSHA256 != command.RequestSHA256 || !proof.PITR.Matches(p.health.RecoveryInput, now) {
			return nil, errors.New("resume PITR missing computed recovery proof")
		}
		p.resumed = p.health.Paused.Paused
		p.resumed.Enabled = true
		p.resumed.Storage.DocumentSHA256 = hash(command)
		p.resumed.Storage.Epoch = hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
		p.resumed.Storage.ClusterTime, p.resumed.Storage.ObservedAt = p.resumed.Storage.Epoch, now
		return p.resumed, nil
	case "resume-recovered-health":
		p.probes++
		if p.probes > vmmaintenance.MaxRecoveryProbes {
			return nil, errors.New("recovered-health probe past the host's maximum")
		}
		// PBM closes the first chunk one full span after PITR resumes.
		if p.probes == 1 || now.Before(p.resumed.Storage.ObservedAt.Add(time.Duration(livePITRSpanNanos.Load()))) {
			return hostoperation.MaintenanceResumeHealthProbe{Pending: true}, nil
		}
		end := hostmongo.Timestamp{Seconds: uint32(now.Unix())}
		if end.Seconds <= p.resumed.Storage.Epoch.Seconds {
			return nil, errors.New("recovered coverage precedes PITR activation")
		}
		p.appendCoverage(t, c, path, end)
		now = f.clock()
		window := p.health.RecoveryInput.Window
		window.End, window.Chunks, window.Bytes = end, window.Chunks+1, window.Bytes+100
		window.IndexSHA256 = hash(window)
		p.recovered = hostoperation.MaintenanceRecoveredHealth{Schema: "HostMaintenanceRecoveredHealthV1",
			OperationID: command.OperationID, BootID: p.begun.BootID, RequestSHA256: command.RequestSHA256,
			PITROutcomeSHA256: hash(p.resumed), Health: p.health.Health, Storage: p.resumed.Storage,
			Window: window, Bridge: p.health.RecoveryInput.Bridge}
		p.refreshHealth(&p.recovered, command.RequestSHA256, now)
		return hostoperation.MaintenanceResumeHealthProbe{Health: &p.recovered}, nil
	case "resume-completion-health":
		var proof hostoperation.MaintenanceResumeCompletionRecovery
		if !canonicalGrowthRecord(command.Payload, &proof) || proof.HealthSHA256 != hash(p.recovered) ||
			proof.RequestSHA256 != command.RequestSHA256 {
			return nil, errors.New("completion missing computed recovery proof")
		}
		// The provider check lasts one minute from its VM read. A renewal after
		// that read spends the minute (live attempt 183).
		if vmRead := proof.Boundary.ValidUntil.Add(-time.Minute); p.renewedAt.After(vmRead) {
			return nil, fmt.Errorf("request renewed %s after the provider check's VM read", p.renewedAt.Sub(vmRead))
		}
		fresh := p.recovered
		p.refreshHealth(&fresh, command.RequestSHA256, now.Add(-liveCompletionHealthAge()))
		fresh.RecordedAt = now
		p.completion = hostoperation.MaintenanceResumeCompletionHealth{Schema: "HostMaintenanceResumeCompletionHealthV1",
			Recovery: proof, Health: fresh, RecordedAt: now}
		return p.completion, nil
	case "resume-complete-boot":
		p.boot = hostoperation.BootStartResult{Schema: "HostBootStartResultV1", BootID: p.begun.BootID,
			AuthorizationSHA256: p.begun.AuthorizationSHA256, EngineSHA256: p.engine.EngineSHA256,
			Loaded: p.engine.Loaded, Started: p.engine.Started, Health: p.completion.Health.Health, CompletedAt: now}
		return p.boot, nil
	case "resume-complete":
		records := map[string]string{}
		for index, step := range []string{"intent", "engine-completed", "mongo-intent", "mongo-acknowledged", "mongo-started",
			"pbm-intent", "pbm-acknowledged", "pbm-started", "health", "pitr-intent", "pitr-completed", "recovered-health", "completion-health"} {
			records[fmt.Sprintf("%02d-%s.json", index, step)] = hash(struct{ Step, Operation string }{step, command.OperationID})
		}
		records["00-intent.json"], records["10-pitr-completed.json"] = p.begun.IntentSHA256, p.recovered.PITROutcomeSHA256
		for index, digest := range p.refreshes {
			records[fmt.Sprintf("request-refresh.%03d.json", index+1)] = digest
		}
		return hostoperation.MaintenanceResumeCompleted{Schema: "HostMaintenanceResumeCompletedV1", OperationID: command.OperationID,
			BootID: p.begun.BootID, RequestSHA256: command.RequestSHA256, StopSealSHA256: p.begun.StopSealSHA256,
			BootJournalSHA256: hash(p.boot), Boot: p.boot, Records: records, RecordedAt: now}, nil
	}
	return nil, errors.New("unexpected resumed maintenance command")
}

func (p *maintenanceSDKRestartPeer) refreshHealth(h *hostoperation.MaintenanceRecoveredHealth, request string, now time.Time) {
	cluster := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
	h.RequestSHA256, h.RecordedAt, h.Health.ObservedAt = request, now, now
	h.Storage.ObservedAt, h.Storage.ClusterTime = now, cluster
	h.Window.ObservedAt, h.Window.Backup.ObservedAt, h.Window.ClusterTime = now, now, cluster
	h.Bridge.ObservedAt, h.Bridge.Backup.ObservedAt = now, now
}

func (p *maintenanceSDKRestartPeer) appendCoverage(t *testing.T, c *ReadClient, path string, end hostmongo.Timestamp) {
	t.Helper()
	unlock, err := lockStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("new PITR coverage provider state", err)
	}
	start := p.input.Window.End
	from, to := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	name := fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", p.input.Window.ReplicaSet, from.Format("20060102"),
		from.Format("20060102150405"), start.Increment, to.Format("20060102150405"), end.Increment)
	body := bytes.Repeat([]byte("x"), 100)
	for index, list := range []*growthStorageSnapshot{&p.bytes.home, &p.bytes.dr} {
		object := RestoreObject{Bucket: list.Bucket, Name: list.Prefix + name, Generation: "124", Size: "100",
			CRC32C: pitrTestCRC(body), TimeCreated: c.clock().UTC()}
		list.Objects = append(list.Objects, object)
		slices.SortFunc(list.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
		state.GrowthReadReplies[backupHash([]byte(sdkGrowthStorageProgram))+":"+backupHash(growthSourceJSON(t, list.growthStorageTarget))] = growthSourceJSON(t, list)
		pinned := objectURL(object.Bucket, object.Name) + "#" + object.Generation
		content := body
		if index == 1 && p.fault == "corrupt-recovered-dr" {
			content = bytes.Repeat([]byte("y"), len(body))
		}
		scriptResponse(t, state.SDK, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(content), 0)
		wire := map[string]any{"bucket": object.Bucket, "name": object.Name, "generation": object.Generation,
			"metageneration": "1", "size": object.Size, "crc32c": object.CRC32C,
			"timeCreated": object.TimeCreated.Format(time.RFC3339Nano), "updated": object.TimeCreated.Format(time.RFC3339Nano)}
		scriptResponse(t, state.SDK, "storage_objects_describe_"+strings.ReplaceAll(objectURL(object.Bucket, object.Name), "/", "_"),
			string(growthSourceJSON(t, wire)), 0)
		maintenanceSDKRetainedObjects(t, &state, *list, c.clock().UTC())
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
}

func maintenanceSDKRetainedObjects(t *testing.T, state *storageFactorySDKState, list growthStorageSnapshot, now time.Time) {
	t.Helper()
	for key, raw := range state.GrowthReadReplies {
		if !strings.HasPrefix(key, backupHash([]byte(sdkRetentionStorageProgram))+":") {
			continue
		}
		var retained retentionStorage
		if json.Unmarshal(raw, &retained) != nil {
			t.Fatal("maintenance retention inventory")
		}
		if retained.Bucket != list.Bucket {
			continue
		}
		for _, object := range list.Objects {
			next := retentionObject{Name: object.Name, Size: object.Size, CRC32C: object.CRC32C, Generation: object.Generation,
				Metageneration: "1", TimeCreated: object.TimeCreated.Format(time.RFC3339Nano), StorageClass: "STANDARD"}
			index := slices.IndexFunc(retained.Objects, func(v retentionObject) bool { return v.Name == object.Name && v.Generation == object.Generation })
			if index < 0 {
				retained.Objects = append(retained.Objects, next)
			} else {
				retained.Objects[index] = next
			}
		}
		slices.SortFunc(retained.Objects, func(a, b retentionObject) int {
			if order := strings.Compare(a.Name, b.Name); order != 0 {
				return order
			}
			left, _ := strconv.ParseUint(a.Generation, 10, 64)
			right, _ := strconv.ParseUint(b.Generation, 10, 64)
			if left < right {
				return -1
			}
			if left > right {
				return 1
			}
			return 0
		})
		body := growthSourceJSON(t, retained)
		if _, err := parseRetentionStorage(body, retained.retentionStorageTarget, now); err != nil {
			t.Fatal("updated maintenance cost inventory", err)
		}
		state.GrowthReadReplies[key] = body
	}
}
