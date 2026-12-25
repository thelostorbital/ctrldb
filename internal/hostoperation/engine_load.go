// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type engineLoadResult struct {
	Schema        string                    `json:"schema"`
	ClaimSHA256   string                    `json:"claimSHA256"`
	EngineSHA256  string                    `json:"engineSHA256"`
	RuntimeSHA256 string                    `json:"runtimeSHA256"`
	Units         []hostsystemd.LoadReceipt `json:"units"`
	Volume        hostvolume.Receipt        `json:"volume"`
	Activated     bool                      `json:"activated"`
}

var managerIdentity = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)

type engineLoadAuthority struct {
	mu        sync.Mutex
	installed *InstalledEngine
	consumed  bool
	manager   string
	started   time.Time
	receipts  []hostsystemd.LoadReceipt
}

// LoadDefinitions loads and pins this installation's two service definitions.
// It starts no process. Runtime and guest mount observations are revalidated;
// controller disk-incarnation and post-start isolation proofs remain separate; this method cannot release the host claim or clean anything up.
func (s *InstalledEngine) LoadDefinitions(ctx context.Context, namespace hostsystemd.Namespace) (*hostsystemd.LoadedUnits, error) {
	if s == nil || s.state == nil || ctx == nil || namespace.EngineSHA256() != s.state.staged.files.SHA256() {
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
	if runtimeFiles.SHA256() != s.state.staged.files.RuntimeSHA256() {
		return nil, errEngineInstall
	}
	authority, err := s.authorizeLoad(ctx, walltime.Now())
	if err != nil {
		return nil, err
	}
	loaded, err := namespace.LoadInstalled(ctx, s.state.staged.files, &runtimeLoadAuthority{engineLoadAuthority: authority, runtime: runtimeFiles, volume: volume})
	if err != nil {
		return nil, err
	}
	if err := loaded.Revalidate(ctx); err != nil {
		loaded.Close()
		return nil, err
	}
	if runtimeFiles.Revalidate(ctx) != nil || volume.Revalidate(ctx) != nil {
		loaded.Close()
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != "" || s.state.verifyLocked(ctx, walltime.Now()) != nil {
		loaded.Close()
		return nil, errEngineInstall
	}
	receipt := engineLoadResult{"HostEngineLoadResultV1", c.Digest(), s.state.staged.files.SHA256(), runtimeFiles.SHA256(), loaded.Receipts(), volume.Receipt(), false}
	if err := writeStageRecord(c.root, "engine.load.result.json", receipt); err != nil {
		loaded.Close()
		return nil, err
	}
	identity, err := c.root.Lstat("engine.load.result.json")
	if err != nil {
		loaded.Close()
		return nil, errEngineInstall
	}
	s.state.loaded = loaded
	s.state.loadResult = &receipt
	s.state.loadIdentity = identity
	return loaded, nil
}
func (s *InstalledEngine) authorizeLoad(ctx context.Context, now time.Time) (*engineLoadAuthority, error) {
	if s == nil || s.state == nil {
		return nil, errEngineInstall
	}
	c := s.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.state.verifyLocked(ctx, now) != nil || s.state.loadAttempted || c.active != "" {
		return nil, errEngineInstall
	}
	s.state.loadAttempted = true
	return &engineLoadAuthority{installed: s}, nil
}
func (a *engineLoadAuthority) BeforeLoad(ctx context.Context, digest, manager string) error {
	if a == nil {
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
	now := walltime.Now()
	if s.verifyLocked(ctx, now) != nil || c.active != "" || digest != s.staged.files.SHA256() || len(manager) > 128 || !managerIdentity.MatchString(manager) {
		return errEngineInstall
	}
	names := []string{s.staged.files.ContainerdUnitName(), s.staged.files.UnitName()}
	records := []string{"engine.load.intent.json", "engine.load.result.json"}
	for _, name := range names {
		records = append(records, "engine.load."+name+".json")
	}
	for _, name := range records {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return errEngineInstall
		}
	}
	intent := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		Manager      string    `json:"manager"`
		Units        []string  `json:"units"`
		CreatedAt    time.Time `json:"createdAt"`
	}{"HostEngineLoadIntentV1", c.Digest(), digest, manager, names, now}
	if err := writeStageRecord(c.root, "engine.load.intent.json", intent); err != nil {
		return err
	}
	if s.verifyLocked(ctx, now) != nil {
		return errEngineInstall
	}
	a.manager = manager
	a.started = now
	return nil
}
func (a *engineLoadAuthority) RecordLoaded(ctx context.Context, receipt hostsystemd.LoadReceipt) error {
	if a == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.installed.state
	c := s.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	names := []string{s.staged.files.ContainerdUnitName(), s.staged.files.UnitName()}
	if a.manager == "" || len(a.receipts) >= len(names) || !receipt.ValidFor(s.staged.files) || receipt.Manager != a.manager || receipt.Unit != names[len(a.receipts)] || receipt.ObjectPath == "" || receipt.ObservedAt.Before(a.started) || receipt.SettingsVerified && !receipt.Referenced {
		return errEngineInstall
	}
	if len(a.receipts) > 0 && !a.receipts[len(a.receipts)-1].SettingsVerified {
		return errEngineInstall
	}
	// Preserve an observed unit even if the approval elapsed after dispatch.
	if c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	record := struct {
		Schema      string                  `json:"schema"`
		ClaimSHA256 string                  `json:"claimSHA256"`
		Receipt     hostsystemd.LoadReceipt `json:"receipt"`
	}{"HostEngineLoadedUnitV1", c.Digest(), receipt}
	if err := writeStageRecord(c.root, "engine.load."+receipt.Unit+".json", record); err != nil {
		return err
	}
	a.receipts = append(slices.Clone(a.receipts), receipt)
	return nil
}

// Called immediately before each manager mutation; this is an observation, not
// a renewed approval or a retry of the already consumed operation intent.
func (a *engineLoadAuthority) Revalidate(ctx context.Context) error {
	if a == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.manager == "" {
		return errEngineInstall
	}
	s := a.installed.state
	c := s.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != "" || s.verifyLocked(ctx, walltime.Now()) != nil {
		return errEngineInstall
	}
	return nil
}

// Runtime bytes and ownership are checked before the durable load intent and
// before every manager mutation. This wrapper cannot authorize service start.
type runtimeLoadAuthority struct {
	*engineLoadAuthority
	runtime *hostruntime.Installation
	volume  *hostvolume.Volume
}

func (a *runtimeLoadAuthority) BeforeLoad(ctx context.Context, digest, manager string) error {
	if a.runtime.Revalidate(ctx) != nil || a.volume.Revalidate(ctx) != nil {
		return errEngineInstall
	}
	return a.engineLoadAuthority.BeforeLoad(ctx, digest, manager)
}
func (a *runtimeLoadAuthority) Revalidate(ctx context.Context) error {
	if a.runtime.Revalidate(ctx) != nil || a.volume.Revalidate(ctx) != nil {
		return errEngineInstall
	}
	return a.engineLoadAuthority.Revalidate(ctx)
}
