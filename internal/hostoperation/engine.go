// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
)

// StagedEngine retains the exact configuration file identities. It does not
// install a systemd unit, start the daemon, or certify backend isolation.
type StagedEngine struct {
	inputs *StagedInputs
	files  host.EngineFiles
}

// StageEngine creates only claim-approved configuration below the claimed root.
// The outer executor must verify the intended host/root before this call and
// prove unit/directory custody and disk identity before starting services, then
// verify their actual process/socket isolation before permitting container work.
func (c *Claim) StageEngine(ctx context.Context, files host.EngineFiles, now time.Time) (*StagedEngine, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errors.New("engine staging requires root on supported Linux amd64")
	}
	return c.stageEngine(ctx, files, now, 0, 0)
}

// Private owner arguments permit actual temporary-filesystem tests without
// exposing a production option to weaken ownership or supported-host checks.
func (c *Claim) stageEngine(ctx context.Context, files host.EngineFiles, now time.Time, uid, gid int) (*StagedEngine, error) {
	if c == nil {
		return nil, errors.New("missing engine staging claim")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(ctx, now); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	if c.active != "" || files.SHA256() == "" || files.SHA256() != c.record.Request.EngineSHA256 {
		return nil, errors.New("engine configuration not approved or operation already attempted")
	}
	bundle, err := hostinstall.Inspect(ctx, c.root, c.key)
	if err != nil || bundle.Digest() != c.bundle.Digest() {
		return nil, errors.New("host release changed before engine staging")
	}
	intent := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		Stack        string    `json:"stack"`
		Unit         string    `json:"unit"`
		CreatedAt    time.Time `json:"createdAt"`
	}{"HostEngineIntentV1", c.Digest(), files.SHA256(), files.StackDirectory(), files.UnitName(), now.UTC()}
	if err := c.check(ctx, now); err != nil {
		return nil, err
	}
	if err := writeStageRecord(c.root, "engine.intent.json", intent); err != nil {
		return nil, err
	}
	staged := &StagedInputs{claim: c, closed: new(bool)}
	complete := false
	defer func() {
		if !complete {
			staged.closeLocked()
		}
	}()
	if err := c.check(ctx, now); err != nil {
		return nil, err
	}
	if err := staged.directory("engine", false); err != nil {
		return nil, err
	}
	for _, payload := range []struct {
		name string
		data []byte
	}{
		{"engine/daemon.json", files.DaemonJSON()},
		{"engine/" + files.UnitName(), files.ServiceUnit()},
		{"engine/containerd.toml", files.ContainerdTOML()},
		{"engine/" + files.ContainerdUnitName(), files.ContainerdUnit()},
	} {
		if err := c.check(ctx, now); err != nil {
			return nil, err
		}
		if err := staged.write(payload.name, payload.data, uid, gid); err != nil {
			return nil, err
		}
	}
	for _, dir := range staged.directories {
		if err := dir.file.Sync(); err != nil {
			return nil, errors.New("engine directory durability unknown")
		}
	}
	if err := syncRoot(c.root); err != nil {
		return nil, err
	}
	if err := staged.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	receipt := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		CompletedAt  time.Time `json:"completedAt"`
		Activated    bool      `json:"activated"`
	}{"HostEngineReceiptV1", c.Digest(), files.SHA256(), now.UTC(), false}
	if err := writeStageRecord(c.root, "engine.result.json", receipt); err != nil {
		return nil, err
	}
	complete = true
	return &StagedEngine{inputs: staged, files: files}, nil
}

// Verify checks the pinned staged files and signed host release. This grants no
// authority over /etc/systemd, runtime/state directories, or running processes.
func (s *StagedEngine) Verify(ctx context.Context, now time.Time) error {
	if s == nil || s.inputs == nil || s.inputs.claim == nil {
		return errors.New("missing staged engine")
	}
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	return s.verifyLocked(ctx, now)
}

func (s *StagedEngine) verifyLocked(ctx context.Context, now time.Time) error {
	c := s.inputs.claim
	if err := s.inputs.verifyLocked(ctx, now); err != nil {
		return err
	}
	if s.files.SHA256() != c.record.Request.EngineSHA256 {
		return errors.New("engine approval changed")
	}
	bundle, err := hostinstall.Inspect(ctx, c.root, c.key)
	if err != nil || bundle.Digest() != c.bundle.Digest() {
		return errors.New("host release changed after engine staging")
	}
	return nil
}
func (s *StagedEngine) Close() {
	if s != nil && s.inputs != nil {
		s.inputs.Close()
	}
}
