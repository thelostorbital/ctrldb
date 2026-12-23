// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// EngineObservation retains the claim-bound engine connection and observations.
// Observation alone grants no job authority. Image preparation and admission are
// explicit transitions; the durable host claim is never released by this handle.
// Like a sync.Mutex, this observation must not be copied after first use.
type EngineObservation struct {
	mongoStarted        *StartedMongo
	mongoReady          *ReadyMongo
	mongoReadyAttempted bool
	mongoAttempted      bool
	admissionAttempted  bool
	currentJob          *engineJob
	mu                  sync.Mutex
	installed           *InstalledEngine
	running             *hostsystemd.RunningUnits
	runtime             *hostruntime.Installation
	volume              *hostvolume.Volume
	processes           *hostsystemd.RunningProcesses
	sockets             *engineSockets
	client              *hostdocker.Client
	record              []byte
	identity            os.FileInfo
	imagesAttempted     bool
	imageResult         []byte
	imageIdentity       os.FileInfo
	closed              bool
}

// ObserveEngine consumes one observation attempt for this original successful
// start. Failure preserves service state and the operation fence; no reconnect,
// stop, deletion or ownership adoption occurs.
func (s *InstalledEngine) ObserveEngine(ctx context.Context, running *hostsystemd.RunningUnits) (*EngineObservation, error) {
	if s == nil || s.state == nil || ctx == nil || running == nil {
		return nil, errEngineInstall
	}
	c := s.state.staged.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	c.mu.Lock()
	if s.state.observeAttempted || s.verifyStartedLocked(ctx, running) != nil {
		c.mu.Unlock()
		return nil, errEngineInstall
	}
	for _, name := range []string{"engine.observe.intent.json", "engine.observe.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			c.mu.Unlock()
			return nil, errEngineInstall
		}
	}
	s.state.observeAttempted = true
	expectedVolume := s.state.loadResult.Volume
	intent := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		CreatedAt    time.Time `json:"createdAt"`
	}{"HostEngineObservationIntentV1", c.Digest(), s.state.staged.files.SHA256(), walltime.Now()}

	err := writeStageRecord(c.root, "engine.observe.intent.json", intent)
	c.mu.Unlock()
	if err != nil {
		return nil, errEngineInstall
	}
	result := &EngineObservation{installed: s, running: running}
	good := false
	defer func() {
		if !good {
			result.Close()
		}
	}()
	layout, err := hostlayout.New(s.state.staged.files.StackDirectory(), s.state.staged.files.DataMount())
	if err != nil {
		return nil, errEngineInstall
	}
	result.volume, err = hostvolume.Inspect(ctx, layout, c.record.Request.DataDevice, c.record.Request.FilesystemUUID)
	if err != nil {
		return nil, errEngineInstall
	}
	if result.volume.Receipt() != expectedVolume {
		return nil, errEngineInstall
	}
	result.runtime, err = hostruntime.Inspect(ctx)
	if err != nil {
		return nil, errEngineInstall
	}
	result.processes, err = running.ObserveProcesses(ctx, result.runtime)
	if err != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	if s.verifyStartedLocked(ctx, running) == nil {
		result.sockets, err = s.observeSocketsLocked(ctx, running.Receipts(), hostpeer.Read)
	} else {
		err = errEngineInstall
	}
	c.mu.Unlock()
	if err != nil {
		return nil, errEngineInstall
	}
	result.client, err = result.processes.OpenEngine(ctx)
	if err != nil {
		return nil, errEngineInstall
	}
	if result.Revalidate(ctx) != nil {
		return nil, errEngineInstall
	}
	fresh, err := result.client.VerifyFresh(ctx, s.state.staged.files)
	if err != nil || result.Revalidate(ctx) != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.verifyStartedLocked(ctx, running) != nil {
		return nil, errEngineInstall
	}
	record := struct {
		Schema       string                 `json:"schema"`
		ClaimSHA256  string                 `json:"claimSHA256"`
		EngineSHA256 string                 `json:"engineSHA256"`
		PeerPID      uint32                 `json:"peerPid"`
		ObservedAt   time.Time              `json:"observedAt"`
		EngineAPI    hostdocker.FreshEngine `json:"engineAPI"`
		ReadyForJobs bool                   `json:"readyForJobs"`
	}{"HostEngineObservationResultV1", c.Digest(), s.state.staged.files.SHA256(), result.client.PeerPID(), walltime.Now(), fresh, false}

	if writeStageRecord(c.root, "engine.observe.result.json", record) != nil {
		return nil, errEngineInstall
	}
	result.record, err = json.Marshal(record)
	if err != nil {
		return nil, errEngineInstall
	}
	result.identity, err = c.root.Lstat("engine.observe.result.json")
	if err != nil || verifyEngineRecord(c.root, "engine.observe.result.json", result.record, result.identity) != nil {
		return nil, errEngineInstall
	}
	good = true
	return result, nil
}
func (s *InstalledEngine) verifyStartedLocked(ctx context.Context, running *hostsystemd.RunningUnits) error {
	state := s.state
	c := state.staged.inputs.claim
	if running == nil || state.running != running || !state.validEngineStepLocked() || state.startIdentity == nil || len(state.startResult) == 0 || state.verifyDirectoriesLocked(ctx, walltime.Now(), false) != nil || state.verifyLoadResult() != nil {
		return errEngineInstall
	}
	return verifyEngineRecord(c.root, "engine.start.result.json", state.startResult, state.startIdentity)
}
func verifyEngineRecord(root *os.Root, name string, expected []byte, identity os.FileInfo) error {
	if root == nil || len(expected) == 0 || identity == nil {
		return errEngineInstall
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode() != 0600 || info.Size() != int64(len(expected)) || !os.SameFile(info, identity) {
		return errEngineInstall
	}
	file, err := root.Open(name)
	if err != nil {
		return errEngineInstall
	}
	defer func() { _ = file.Close() }()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(actual, info) || !hostfs.OwnedByCurrentUser(file) {
		return errEngineInstall
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	after, statErr := root.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(after, identity) || after.Mode() != 0600 || !bytes.Equal(data, expected) {
		return errEngineInstall
	}
	return nil
}

func (r *EngineObservation) Revalidate(ctx context.Context) error {
	if r == nil || ctx == nil {
		return errEngineInstall
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revalidateLocked(ctx, true)
}

// Caller holds r.mu. Image callbacks skip API reads while the client gate is held.
func (r *EngineObservation) revalidateLocked(ctx context.Context, checkAPI bool) error {
	if r.closed || r.installed == nil || r.sockets == nil || r.processes == nil || r.volume == nil || r.client == nil {
		return errEngineInstall
	}
	c := r.installed.state.staged.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	defer phaseSince(ctx, "engine-revalidate", time.Now())
	if len(r.imageResult) > 0 && verifyEngineRecord(c.root, "engine.images.result.json", r.imageResult, r.imageIdentity) != nil {
		return errEngineInstall
	}
	if len(r.record) > 0 && verifyEngineRecord(c.root, "engine.observe.result.json", r.record, r.identity) != nil {
		return errEngineInstall
	}
	timed := func(name string, check func() error) error {
		defer phaseSince(ctx, name, time.Now())
		return check()
	}
	started := func() error { return r.installed.verifyStartedLocked(ctx, r.running) }
	processes := func() error { return r.processes.Revalidate(ctx) }
	volume := func() error { return r.volume.Revalidate(ctx) }
	if timed("engine-started", started) != nil || timed("engine-processes", processes) != nil || timed("engine-volume", volume) != nil || timed("engine-sockets", func() error { return r.sockets.check(ctx, hostpeer.Read, false) }) != nil || (checkAPI && r.client.VerifyConfiguration(ctx, r.installed.state.staged.files) != nil) || timed("engine-processes", processes) != nil || timed("engine-volume", volume) != nil {
		return errEngineInstall
	}
	return timed("engine-started", started)
}
func (r *EngineObservation) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	r.client.Close()
	r.processes.Close()
	r.runtime.Close()
	r.volume.Close()
}
