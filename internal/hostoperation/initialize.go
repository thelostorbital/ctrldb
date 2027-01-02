// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errInitialization = errors.New("host initialization incomplete or refused; preserve original claim and investigate")

// InitializationInputs contain already approved engine paths and host-generated
// credentials. They are never serialized or logged by the coordinator. Runtime
// files must match the compiled vendor catalog, as enforced by InstallRuntime.
// The caller owns credential escrow and the controller's environment lock.
type InitializationInputs struct {
	Engine           host.EngineFiles
	PrivateIP        netip.Addr
	RuntimeDirectory string
	Jobs             Materials
	Mongo            MongoMaterials
	AuthorityKey     host.Secret
}

// InitializedHost retains every descriptor needed to revalidate the original
// running stack and configure PBM. Do not copy this handle. Close releases only
// local descriptors; neither success nor failure releases the durable claim,
// stops services, rolls back resources, or certifies backup protection.
type InitializedHost struct {
	mu              sync.Mutex
	closed          bool
	escrowAttempted bool
	escrowComplete  bool
	escrowSteps     *escrowStepState
	accessAttempted bool
	// restoreBase is the verified base-restore record of a rehearsal target;
	// a point-in-time restore is admitted only after it.
	restoreBase []byte
	// recoveryStep counts a recovery's completed commands, in RecoveryKinds
	// order; recoveryPaused is its storage state while PITR is held off and
	// recoveryPermit the reviewed backup and second every command must name.
	recoveryStep   int
	recoveryPaused *hostmongo.PBMPITRMaintenanceState
	recoveryPermit *RestoreRehearsalPermit
	privateIP      netip.Addr
	closeHandles   []func()
	claim          *Claim
	runtimeSHA256  string
	engine         *EngineObservation
	inputs         *StagedInputs
	recovery       *StagedInputs
	pbmInputs      *StagedPBMInputs
	ready          *ReadyMongo
	job            *EngineJob
	pbm            *StartedPBM
	heartbeat      PBMHeartbeatReceipt
}

// Initialize performs one continuous native startup: runtime, credentials,
// isolated engine, Mongo readiness, the fixed three initialization jobs and
// original-job cleanup, then PBM process and advancing heartbeat verification.
// The caller must retain the original claim and an approved controller session.
// All mutations still pass through the existing concrete claim-bound APIs.
func (c *Claim) Initialize(ctx context.Context, input InitializationInputs) (_ *InitializedHost, returnErr error) {
	stage := "admission"
	defer func() {
		if returnErr != nil {
			returnErr = initializationFailureDiagnostic{stage}
		}
	}()
	if c == nil || ctx == nil || ctx.Err() != nil {
		return nil, errInitialization
	}
	ctx, state := newInitializedHost(ctx, c, input.PrivateIP)
	defer func() {
		if returnErr != nil {
			state.Close()
		}
	}()
	if err := c.admitInitialization(ctx, input); err != nil {
		return nil, err
	}
	stage = "layout"
	layout, err := hostlayout.New(input.Engine.StackDirectory(), input.Engine.DataMount())
	if err != nil {
		return nil, errInitialization
	}
	stage = "volume"
	volume, err := hostvolume.Inspect(ctx, layout, c.record.Request.DataDevice, c.record.Request.FilesystemUUID)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, volume.Close)
	stage = "recovery-material"
	state.recovery, err = c.stageRecovery(ctx, input)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, state.recovery.Close)
	stage = "runtime-install"
	binaries, err := c.InstallRuntime(ctx, input.RuntimeDirectory)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, binaries.Close)
	state.runtimeSHA256 = binaries.SHA256()
	stage = "job-inputs"
	state.inputs, err = c.StageInputs(ctx, input.Jobs, walltime.Now())
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, state.inputs.Close)
	stage = "mongo-inputs"
	mongoInputs, err := c.StageMongoInputs(ctx, input.Engine, input.PrivateIP, input.Mongo, walltime.Now())
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, mongoInputs.Close)
	stage = "pbm-inputs"
	state.pbmInputs, err = state.inputs.StagePBMInputs(ctx, mongoInputs, input.Jobs.PBMPassword, walltime.Now())
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, state.pbmInputs.Close)
	stage = "data-directory"
	data, err := mongoInputs.CreateDataDirectory(ctx, volume)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, data.Close)
	stage = "engine-stage"
	staged, err := c.StageEngine(ctx, input.Engine, walltime.Now())
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, staged.Close)
	stage = "systemd-open"
	manager, err := hostsystemd.Open(ctx)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, manager.Close)
	stage = "engine-namespace"
	namespace, err := manager.DiscoverEmptyNamespace(ctx, input.Engine)
	if err != nil {
		return nil, errInitialization
	}
	stage = "engine-install"
	installed, err := staged.InstallFiles(ctx, namespace, walltime.Now())
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, installed.Close)
	stage = "engine-load"
	loaded, err := installed.LoadDefinitions(ctx, namespace)
	if err != nil {
		return nil, errInitialization
	}
	stage = "engine-start"
	running, err := installed.StartServices(ctx, loaded)
	if err != nil {
		return nil, errInitialization
	}
	stage = "engine-observe"
	state.engine, err = installed.ObserveEngine(ctx, running)
	if err != nil {
		return nil, errInitialization
	}
	state.closeHandles = append(state.closeHandles, state.engine.Close)
	stage = "image-prepare"
	if state.engine.PrepareImages(ctx) != nil {
		return nil, errInitialization
	}
	stage = "mongo-start"
	mongo, err := state.engine.StartMongo(ctx, data)
	if err != nil {
		return nil, errInitialization
	}
	stage = "mongo-ready"
	state.ready, err = mongo.VerifyReady(ctx)
	if err != nil || state.ready.Revalidate(ctx) != nil {
		return nil, errInitialization
	}
	stage = "job-prepare"
	state.job, err = state.engine.PrepareFirstJob(ctx, state.inputs)
	if err != nil {
		return nil, errInitialization
	}
	for index := range c.record.Request.Scripts {
		stage = []string{"replica-set-job", "root-user-job", "pbm-user-job"}[index]
		if _, err = state.job.Run(ctx, 5*time.Minute); err != nil {
			return nil, errInitialization
		}
		stage = "mongo-revalidate"
		if state.ready.Revalidate(ctx) != nil {
			return nil, errInitialization
		}
		if index+1 < len(c.record.Request.Scripts) {
			stage = "job-next"
			state.job, err = state.job.Next(ctx)
			if err != nil {
				return nil, errInitialization
			}
		}
	}
	stage = "pbm-inputs-verify"
	if state.pbmInputs.Verify(ctx, walltime.Now()) != nil {
		return nil, errInitialization
	}
	stage = "pbm-start"
	state.pbm, err = state.job.StartPBM(ctx, state.pbmInputs)
	if err != nil {
		return nil, errInitialization
	}
	stage = "pbm-heartbeat"
	state.heartbeat, err = state.pbm.VerifyHeartbeat(ctx)
	if err != nil || state.pbm.Revalidate(ctx) != nil {
		return nil, errInitialization
	}
	stage = "recovery-verify"
	if state.recovery.Verify(ctx, walltime.Now()) != nil {
		return nil, errInitialization
	}
	// This is an initialization milestone, never a terminal operation success.
	stage = "result-record"
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil || writeStageRecord(c.root, "host.initialize.result.json", struct {
		Schema                   string              `json:"schema"`
		ClaimSHA256              string              `json:"claimSHA256"`
		Heartbeat                PBMHeartbeatReceipt `json:"heartbeat"`
		BackupProtectionVerified bool                `json:"backupProtectionVerified"`
		ClaimReleased            bool                `json:"claimReleased"`
	}{"HostInitializationResultV1", c.Digest(), state.heartbeat, false, false}) != nil {
		return nil, errInitialization
	}
	return state, nil
}

// The systemd connection retains this context. Successful initialization hands
// its lifetime to the returned host so protection can revalidate that original
// connection. Parent cancellation and the original claim deadline still apply.
func newInitializedHost(parent context.Context, claim *Claim, privateIP netip.Addr) (context.Context, *InitializedHost) {
	ctx, cancel := context.WithDeadline(parent, claim.record.Request.ExpiresAt)
	return ctx, &InitializedHost{claim: claim, privateIP: privateIP, closeHandles: []func(){cancel}}
}

func (c *Claim) admitInitialization(ctx context.Context, input InitializationInputs) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := walltime.Now()
	expected := []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}
	if !c.nativeKernelChecked || c.initializationAttempted || c.runtimeInstallAttempted || c.active != "" || c.root == nil || c.root.Name() != input.Engine.StackDirectory() || input.Engine.SHA256() == "" || input.Engine.SHA256() != c.record.Request.EngineSHA256 || !slices.Equal(c.record.Request.Scripts, expected) || input.RuntimeDirectory == "" || c.check(ctx, now) != nil {
		return errInitialization
	}
	layout, err := hostlayout.New(input.Engine.StackDirectory(), input.Engine.DataMount())
	if err != nil || verifyMongoNetwork(ctx, c.metadata, c.record.Request, input.PrivateIP) != nil {
		return errInitialization
	}
	jobs, err := c.materialFiles(input.Jobs, now)
	if err != nil {
		return errInitialization
	}
	defer func() {
		for _, data := range jobs {
			clear(data)
		}
	}()
	mongo, _, err := c.mongoMaterialFiles(layout, input.PrivateIP, input.Mongo, now)
	if err != nil {
		return errInitialization
	}
	defer func() {
		for _, data := range mongo {
			clear(data)
		}
	}()
	recovery, err := c.recoveryMaterialFiles(input, now)
	if err != nil {
		return errInitialization
	}
	clearRecoveryMaterial(recovery)
	// Material and network validation can consume the remaining approval window.
	if c.check(ctx, walltime.Now()) != nil || ctx.Err() != nil {
		return errInitialization
	}
	// Consume before the first durable write; ambiguity cannot authorize replay.
	c.initializationAttempted = true
	if writeStageRecord(c.root, "host.initialize.intent.json", struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		PrivateIP    string    `json:"privateIP"`
		CreatedAt    time.Time `json:"createdAt"`
	}{"HostInitializationIntentV1", c.Digest(), input.Engine.SHA256(), input.PrivateIP.String(), now}) != nil {
		return errInitialization
	}
	return nil
}

// HeartbeatReceipt records a fresh, single-use pair for the controller after
// checking the retained original process, claim and recovery material. The
// initialization pair remains immutable; neither pair certifies storage protection.
func (s *InitializedHost) HeartbeatReceipt(ctx context.Context) (PBMHeartbeatReceipt, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return PBMHeartbeatReceipt{}, errInitialization
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.pbm == nil || s.claim == nil || s.heartbeat.ClaimSHA256 != s.claim.Digest() || s.pbm.Revalidate(ctx) != nil || s.recovery.Verify(ctx, walltime.Now()) != nil {
		return PBMHeartbeatReceipt{}, errInitialization
	}
	return s.pbm.reportHeartbeat(ctx, s.heartbeat)
}

func (s *InitializedHost) ConfigureStorage(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedPBMStorageProtection) (PBMStorageReceipt, error) {
	if s == nil {
		return PBMStorageReceipt{FailureStage: "host-input"}, errInitialization
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pbm.stopStorageSteps()
	if ctx == nil || ctx.Err() != nil {
		return PBMStorageReceipt{FailureStage: "host-input"}, errInitialization
	}
	if s.closed || s.pbm == nil || s.recovery == nil || (s.escrowSteps != nil && !s.escrowComplete) || s.recovery.Verify(ctx, walltime.Now()) != nil {
		return PBMStorageReceipt{FailureStage: "host-recovery"}, errInitialization
	}
	return s.pbm.ConfigureStorage(ctx, desired, permit)
}

func (s *InitializedHost) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.pbm.stopStorageSteps()
	for i := len(s.closeHandles) - 1; i >= 0; i-- {
		s.closeHandles[i]()
	}
	s.closeHandles = nil
}
