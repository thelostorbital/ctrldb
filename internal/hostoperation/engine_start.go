// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const engineStartStep = "engine-start"

type engineStartAuthority struct {
	mu        sync.Mutex
	installed *InstalledEngine
	consumed  bool
	manager   string
	started   time.Time
	pending   string
	queued    *hostsystemd.StartReceipt
	completed []hostsystemd.StartReceipt
}

// StartServices starts only this claim's loaded private engine. It preserves the
// active operation fence even on success: socket/process isolation, database
// readiness and terminal quiescence still require independent verification.
// Failure never retries, stops a service, or deletes partial state.
func (s *InstalledEngine) StartServices(ctx context.Context, loaded *hostsystemd.LoadedUnits) (*hostsystemd.RunningUnits, error) {
	if s == nil || s.state == nil || ctx == nil || loaded == nil {
		return nil, errEngineInstall
	}
	c := s.state.staged.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	layout, err := hostlayout.New(s.state.staged.files.StackDirectory(), s.state.staged.files.DataMount())
	if err != nil {
		return nil, errEngineInstall
	}
	volume, err := hostvolume.Inspect(ctx, layout, c.record.Request.DataDevice, c.record.Request.FilesystemUUID)
	if err != nil {
		return nil, err
	}
	defer volume.Close()
	runtimeFiles, err := hostruntime.Inspect(ctx)
	if err != nil {
		return nil, err
	}
	defer runtimeFiles.Close()
	a, err := s.authorizeStart(ctx, loaded, volume.Receipt(), runtimeFiles.SHA256())
	if err != nil {
		return nil, err
	}
	running, err := loaded.StartUnits(ctx, &runtimeStartAuthority{a, runtimeFiles, volume})
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			running.Close()
		}
	}()
	if running.Revalidate(ctx) != nil || runtimeFiles.Revalidate(ctx) != nil || volume.Revalidate(ctx) != nil || a.Revalidate(ctx) != nil {
		return nil, errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(a.completed) != 2 || !slices.Equal(a.completed, running.Receipts()) || c.active != engineStartStep || s.state.verifyDirectoriesLocked(ctx, walltime.Now(), false) != nil {
		return nil, errEngineInstall
	}
	result := struct {
		Schema            string                     `json:"schema"`
		ClaimSHA256       string                     `json:"claimSHA256"`
		Units             []hostsystemd.StartReceipt `json:"units"`
		IsolationVerified bool                       `json:"isolationVerified"`
	}{"HostEngineStartResultV1", c.Digest(), running.Receipts(), false}
	if writeStageRecord(c.root, "engine.start.result.json", result) != nil {
		return nil, errEngineInstall
	}
	identity, err := c.root.Lstat("engine.start.result.json")
	if err != nil {
		return nil, errEngineInstall
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, errEngineInstall
	}
	s.state.running = running
	s.state.startIdentity = identity
	s.state.startResult = encoded
	good = true
	return running, nil
}

func (s *InstalledEngine) authorizeStart(ctx context.Context, loaded *hostsystemd.LoadedUnits, volume hostvolume.Receipt, runtimeDigest string) (*engineStartAuthority, error) {
	if s == nil || s.state == nil || loaded == nil {
		return nil, errEngineInstall
	}
	c := s.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	state := s.state
	if state.startAttempted || c.active != "" || state.loaded != loaded || state.loadResult == nil || state.loadResult.Volume != volume || state.loadResult.RuntimeSHA256 != runtimeDigest || runtimeDigest != state.staged.files.RuntimeSHA256() || state.verifyLocked(ctx, walltime.Now()) != nil || state.verifyLoadResult() != nil {
		return nil, errEngineInstall
	}
	state.startAttempted = true
	c.active = engineStartStep
	return &engineStartAuthority{installed: s}, nil
}

// Compare against the exact result retained only after a successful load in this
// process. Reopening a journal cannot mint activation authority or resume work.
func (s *engineInstallation) verifyLoadResult() error {
	if s.loadResult == nil || s.loadIdentity == nil || s.loaded == nil {
		return errEngineInstall
	}
	data, err := json.Marshal(s.loadResult)
	if err != nil {
		return errEngineInstall
	}
	root := s.staged.inputs.claim.root
	info, err := root.Lstat("engine.load.result.json")
	if err != nil || !info.Mode().IsRegular() || info.Mode() != 0600 || info.Size() != int64(len(data)) || !os.SameFile(s.loadIdentity, info) {
		return errEngineInstall
	}
	file, err := root.Open("engine.load.result.json")
	if err != nil {
		return errEngineInstall
	}
	defer func() { _ = file.Close() }()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || !hostfs.OwnedByCurrentUser(file) {
		return errEngineInstall
	}
	saved, err := io.ReadAll(io.LimitReader(file, int64(len(data))+1))
	if err != nil || !bytes.Equal(data, saved) {
		return errEngineInstall
	}
	return nil
}
func (a *engineStartAuthority) check(ctx context.Context) error {
	s := a.installed.state
	c := s.staged.inputs.claim
	if c.active != engineStartStep || s.verifyDirectoriesLocked(ctx, walltime.Now(), a.pending == "" && len(a.completed) == 0) != nil || s.verifyLoadResult() != nil {
		return errEngineInstall
	}
	return nil
}
func (a *engineStartAuthority) BeforeStart(ctx context.Context, digest, manager string, units []string) error {
	if a == nil || a.installed == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.consumed {
		return errEngineInstall
	}
	a.consumed = true
	s := a.installed.state
	c := s.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	names := []string{s.staged.files.ContainerdUnitName(), s.staged.files.UnitName()}
	if a.check(ctx) != nil || digest != s.staged.files.SHA256() || len(manager) > 128 || !managerIdentity.MatchString(manager) || !slices.Equal(names, units) || len(s.loadResult.Units) != 2 {
		return errEngineInstall
	}
	for _, r := range s.loadResult.Units {
		if r.Manager != manager || !r.Referenced || !r.SettingsVerified {
			return errEngineInstall
		}
	}
	records := []string{"engine.start.intent.json", "engine.start.result.json"}
	for _, name := range names {
		for _, suffix := range []string{"intent", "queued", "completed"} {
			records = append(records, "engine.start."+name+"."+suffix+".json")
		}
	}
	for _, name := range records {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return errEngineInstall
		}
	}
	now := walltime.Now()
	intent := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		Manager      string    `json:"manager"`
		Units        []string  `json:"units"`
		CreatedAt    time.Time `json:"createdAt"`
	}{"HostEngineStartIntentV1", c.Digest(), digest, manager, names, now}
	if writeStageRecord(c.root, "engine.start.intent.json", intent) != nil {
		return errEngineInstall
	}
	a.manager, a.started = manager, now
	return nil
}
func (a *engineStartAuthority) BeforeUnit(ctx context.Context, unit string) error {
	if a == nil || a.installed == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.installed.state
	c := s.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	names := []string{s.staged.files.ContainerdUnitName(), s.staged.files.UnitName()}
	if a.manager == "" || a.pending != "" || len(a.completed) >= len(names) || unit != names[len(a.completed)] || a.check(ctx) != nil {
		return errEngineInstall
	}
	if len(a.completed) > 0 && !a.completed[len(a.completed)-1].RunningVerified {
		return errEngineInstall
	}
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		Unit        string    `json:"unit"`
		Manager     string    `json:"manager"`
		CreatedAt   time.Time `json:"createdAt"`
	}{"HostEngineUnitStartIntentV1", c.Digest(), unit, a.manager, walltime.Now()}
	if writeStageRecord(c.root, "engine.start."+unit+".intent.json", intent) != nil {
		return errEngineInstall
	}
	a.pending = unit
	return nil
}
func (a *engineStartAuthority) Revalidate(ctx context.Context) error {
	if a == nil || a.installed == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.installed.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.manager == "" {
		return errEngineInstall
	}
	return a.check(ctx)
}
func (a *engineStartAuthority) RecordQueued(ctx context.Context, r hostsystemd.StartReceipt) error {
	return a.record(ctx, r, false)
}
func (a *engineStartAuthority) RecordCompleted(ctx context.Context, r hostsystemd.StartReceipt) error {
	return a.record(ctx, r, true)
}
func (a *engineStartAuthority) record(ctx context.Context, r hostsystemd.StartReceipt, completed bool) error {
	if a == nil || a.installed == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.installed.state
	c := s.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.manager == "" || a.pending == "" || r.Unit != a.pending || r.Schema != "HostUnitStartV1" || r.EngineSHA256 != s.staged.files.SHA256() || r.Manager != a.manager || r.JobID == 0 || r.JobPath != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(r.JobID), 10) || r.ObservedAt.Location() != time.UTC || r.ObservedAt.Before(a.started) || r.ObservedAt.After(walltime.Now()) || c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	suffix := "queued"
	if !completed {
		if a.queued != nil || r.Result != "" || r.RunningVerified || r.MainPID != 0 || r.InvocationID != "" {
			return errEngineInstall
		}
	} else {
		if a.queued == nil || r.JobID != a.queued.JobID || r.ObservedAt.Before(a.queued.ObservedAt) || !slices.Contains([]string{"done", "canceled", "timeout", "failed", "dependency", "skipped"}, r.Result) {
			return errEngineInstall
		}
		if r.RunningVerified {
			id, err := hex.DecodeString(r.InvocationID)
			if r.Result != "done" || r.MainPID <= 1 || err != nil || len(id) != 16 || hex.EncodeToString(id) != r.InvocationID || bytes.Equal(id, make([]byte, 16)) {
				return errEngineInstall
			}
		} else if r.MainPID != 0 || r.InvocationID != "" {
			return errEngineInstall
		}
		suffix = "completed"
	}
	result := struct {
		Schema      string                   `json:"schema"`
		ClaimSHA256 string                   `json:"claimSHA256"`
		Receipt     hostsystemd.StartReceipt `json:"receipt"`
	}{"HostEngineUnitStartResultV1", c.Digest(), r}
	if writeStageRecord(c.root, "engine.start."+r.Unit+"."+suffix+".json", result) != nil {
		return errEngineInstall
	}
	if completed {
		a.completed = append(a.completed, r)
		a.pending = ""
		a.queued = nil
	} else {
		a.queued = &r
	}
	return nil
}

type runtimeStartAuthority struct {
	*engineStartAuthority
	runtime *hostruntime.Installation
	volume  *hostvolume.Volume
}

func (a *runtimeStartAuthority) BeforeStart(ctx context.Context, digest, manager string, units []string) error {
	if a.runtime.Revalidate(ctx) != nil || a.volume.Revalidate(ctx) != nil {
		return errEngineInstall
	}
	return a.engineStartAuthority.BeforeStart(ctx, digest, manager, units)
}
func (a *runtimeStartAuthority) Revalidate(ctx context.Context) error {
	if a.runtime.Revalidate(ctx) != nil || a.volume.Revalidate(ctx) != nil {
		return errEngineInstall
	}
	return a.engineStartAuthority.Revalidate(ctx)
}
