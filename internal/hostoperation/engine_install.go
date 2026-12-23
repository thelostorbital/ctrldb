// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errEngineInstall = errors.New("engine installation incomplete or changed; preserve files and operation claim")

// InstalledEngine pins this process's newly created files and directories. It
// grants no service-start or deletion authority. Closing preserves all evidence.
// The host and existing system directories must already be administrator-owned.
type InstalledEngine struct{ state *engineInstallation }
type engineInstallation struct {
	jobStep          string
	jobIndex         int
	jobHistory       []jobEvidence
	jobAdmission     []byte
	jobIdentity      os.FileInfo
	loadAttempted    bool
	startAttempted   bool
	running          *hostsystemd.RunningUnits
	startResult      []byte
	startIdentity    os.FileInfo
	observeAttempted bool
	loaded           *hostsystemd.LoadedUnits
	loadResult       *engineLoadResult
	loadIdentity     os.FileInfo
	stack            string
	stackIdentity    os.FileInfo
	staged           *StagedEngine
	parents          []*engineParent
	entries          []engineEntry
	closed           bool
}
type engineParent struct {
	name     string
	root     *os.Root
	identity os.FileInfo
}
type engineEntry struct {
	parent    *engineParent
	item      stagedFile
	directory bool
}
type engineTarget struct {
	Parent    string `json:"parent"`
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
	SHA256    string `json:"sha256,omitempty"`
	data      []byte
}

// InstallFiles installs only the two approved unit files and two fresh private
// directories. It never reloads systemd, enables units, starts daemons, modifies
// existing paths, or rolls back a partial write. Before activation the executor
// must validate effective units, directory custody, binaries and disk identity.
func (s *StagedEngine) InstallFiles(ctx context.Context, namespace hostsystemd.Namespace, now time.Time) (*InstalledEngine, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || s == nil || s.inputs == nil || s.inputs.claim == nil {
		return nil, errEngineInstall
	}
	if namespace.EngineSHA256() != s.files.SHA256() || !slices.Equal(namespace.Units(), []string{s.files.ContainerdUnitName(), s.files.UnitName()}) || !slices.Contains(namespace.Paths(), "/etc/systemd/system") {
		return nil, errEngineInstall
	}
	return s.installFiles(ctx, now, s.files.StackDirectory(), "/etc/systemd/system", "/run", "/var/lib", namespace.Revalidate)
}

// Private paths/callback support real temporary-filesystem failure tests. The
// public boundary fixes paths and requires a live sealed systemd result.
func (s *StagedEngine) installFiles(ctx context.Context, now time.Time, stack, units, run, state string, revalidate func(context.Context) error) (*InstalledEngine, error) {
	if s == nil || s.inputs == nil || s.inputs.claim == nil || revalidate == nil {
		return nil, errEngineInstall
	}
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := s.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	if c.active != "" {
		return nil, errEngineInstall
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	bound, err := os.Lstat(stack)
	held, heldErr := c.root.Stat(".")
	if err != nil || heldErr != nil || !bound.IsDir() || bound.Mode().Perm() != 0700 || !os.SameFile(bound, held) {
		return nil, errEngineInstall
	}
	if err := revalidate(ctx); err != nil {
		return nil, errEngineInstall
	}
	targets := []engineTarget{
		{Parent: run, Name: filepath.Base(s.files.RuntimeDirectory()), Directory: true},
		{Parent: state, Name: filepath.Base(s.files.StateDirectory()), Directory: true},
		{Parent: units, Name: s.files.ContainerdUnitName(), data: s.files.ContainerdUnit()},
		{Parent: units, Name: s.files.UnitName(), data: s.files.ServiceUnit()},
	}
	installed := &engineInstallation{staged: s, stack: stack, stackIdentity: held}
	good := false
	defer func() {
		if !good {
			installed.closeLocked()
		}
	}()
	parents := map[string]*engineParent{}
	for i := range targets {
		target := &targets[i]
		if !target.Directory {
			sum := sha256.Sum256(target.data)
			target.SHA256 = hex.EncodeToString(sum[:])
		}
		parent := parents[target.Parent]
		if parent == nil {
			parent, err = openEngineParent(target.Parent)
			if err != nil {
				return nil, errEngineInstall
			}
			parents[target.Parent] = parent
			installed.parents = append(installed.parents, parent)
		}
		if _, err := parent.root.Lstat(target.Name); !errors.Is(err, os.ErrNotExist) {
			return nil, errEngineInstall
		}
	}
	records := []string{"engine.install.intent.json", "engine.install.result.json"}
	for _, target := range targets {
		records = append(records, engineReceiptName(target))
	}
	for _, name := range records {
		if _, err := c.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errEngineInstall
		}
	}
	if err := s.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	intent := struct {
		Schema       string         `json:"schema"`
		ClaimSHA256  string         `json:"claimSHA256"`
		EngineSHA256 string         `json:"engineSHA256"`
		Targets      []engineTarget `json:"targets"`
		CreatedAt    time.Time      `json:"createdAt"`
	}{"HostEngineInstallIntentV1", c.Digest(), s.files.SHA256(), targets, now.UTC()}
	if err := writeStageRecord(c.root, "engine.install.intent.json", intent); err != nil {
		return nil, err
	}
	for index, target := range targets {
		if err := installed.verifyLocked(ctx, now); err != nil {
			return nil, err
		}
		// Recheck the still-empty unit namespace immediately before its first write.
		if index == 2 && revalidate(ctx) != nil {
			return nil, errEngineInstall
		}
		if err := installed.verifyLocked(ctx, now); err != nil {
			return nil, err
		}
		if err := installed.create(parents[target.Parent], target); err != nil {
			return nil, err
		}
		receipt := struct {
			Schema      string       `json:"schema"`
			ClaimSHA256 string       `json:"claimSHA256"`
			Target      engineTarget `json:"target"`
			CreatedAt   time.Time    `json:"createdAt"`
		}{"HostEngineFileReceiptV1", c.Digest(), target, walltime.Now()}
		if err := writeStageRecord(c.root, engineReceiptName(target), receipt); err != nil {
			return nil, err
		}
	}
	if err := installed.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	receipt := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		CompletedAt  time.Time `json:"completedAt"`
		Activated    bool      `json:"activated"`
	}{"HostEngineInstallReceiptV1", c.Digest(), s.files.SHA256(), walltime.Now(), false}
	if err := writeStageRecord(c.root, "engine.install.result.json", receipt); err != nil {
		return nil, err
	}
	good = true
	return &InstalledEngine{state: installed}, nil
}

func engineReceiptName(target engineTarget) string {
	return "engine.install." + target.Name + "." + filepath.Base(target.Parent) + ".json"
}

func openEngineParent(name string) (*engineParent, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errEngineInstall
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, errEngineInstall
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || !hostfs.RootOwnedByCurrentUser(root) {
		_ = root.Close()
		return nil, errEngineInstall
	}
	return &engineParent{name: name, root: root, identity: info}, nil
}
func (p *engineParent) verify() error {
	info, err := os.Lstat(p.name)
	actual, statErr := p.root.Stat(".")
	if err != nil || statErr != nil || !hostfs.RootOwnedByCurrentUser(p.root) || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !os.SameFile(p.identity, info) || !os.SameFile(p.identity, actual) {
		return errEngineInstall
	}
	return nil
}
func (s *engineInstallation) create(parent *engineParent, target engineTarget) error {
	if parent.verify() != nil {
		return errEngineInstall
	}
	var file *os.File
	var err error
	if target.Directory {
		if parent.root.Mkdir(target.Name, 0700) != nil {
			return errEngineInstall
		}
		file, err = parent.root.Open(target.Name)
	} else {
		file, err = parent.root.OpenFile(target.Name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0400)
	}
	if err != nil {
		return errEngineInstall
	}
	item := stagedFile{name: target.Name, file: file, size: int64(len(target.data)), digest: sha256.Sum256(target.data)}
	good := false
	defer func() {
		if !good {
			_ = file.Close()
		}
	}()
	if !target.Directory {
		n, err := file.Write(target.data)
		if err != nil || n != len(target.data) {
			return errEngineInstall
		}
	}
	if file.Sync() != nil || syncRoot(parent.root) != nil {
		return errEngineInstall
	}
	item.identity, err = file.Stat()
	if err != nil {
		return errEngineInstall
	}
	s.entries = append(s.entries, engineEntry{parent: parent, item: item, directory: target.Directory})
	good = true
	return nil
}
func (s *engineInstallation) verifyLocked(ctx context.Context, now time.Time) error {
	return s.verifyDirectoriesLocked(ctx, now, true)
}
func (s *engineInstallation) verifyDirectoriesLocked(ctx context.Context, now time.Time, requireEmpty bool) error {
	if s.closed || s.staged.verifyLocked(ctx, now) != nil {
		return errEngineInstall
	}
	stack, err := os.Lstat(s.stack)
	if err != nil || !stack.IsDir() || stack.Mode().Perm() != 0700 || !os.SameFile(stack, s.stackIdentity) {
		return errEngineInstall
	}
	for _, parent := range s.parents {
		if parent.verify() != nil {
			return errEngineInstall
		}
	}
	for _, entry := range s.entries {
		if ctx.Err() != nil {
			return errEngineInstall
		}
		info, err := entry.parent.root.Lstat(entry.item.name)
		if err != nil || !hostfs.OwnedByCurrentUser(entry.item.file) || !os.SameFile(info, entry.item.identity) || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errEngineInstall
		}
		if entry.directory {
			if !info.IsDir() || info.Mode().Perm() != 0700 {
				return errEngineInstall
			}
			if !requireEmpty {
				continue
			}
			dir, err := entry.parent.root.Open(entry.item.name)
			if err != nil {
				return errEngineInstall
			}
			names, readErr := dir.Readdirnames(1)
			closeErr := dir.Close()
			if len(names) != 0 || readErr != io.EOF || closeErr != nil {
				return errEngineInstall
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Size() != entry.item.size {
			return errEngineInstall
		}
		data := make([]byte, entry.item.size)
		n, err := entry.item.file.ReadAt(data, 0)
		if (err != nil && err != io.EOF) || int64(n) != entry.item.size || sha256.Sum256(data) != entry.item.digest {
			return errEngineInstall
		}
	}
	return nil
}

// Verify checks the installed files and still-empty private directories. It is
// a pre-activation check, not an observation of effective or running services.
func (s *InstalledEngine) Verify(ctx context.Context, now time.Time) error {
	if s == nil || s.state == nil || ctx == nil {
		return errEngineInstall
	}
	c := s.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	return s.state.verifyLocked(ctx, now)
}
func (s *InstalledEngine) Close() {
	if s == nil || s.state == nil {
		return
	}
	c := s.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	s.state.closeLocked()
}
func (s *engineInstallation) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	for _, entry := range s.entries {
		_ = entry.item.file.Close()
	}
	for _, parent := range s.parents {
		_ = parent.root.Close()
	}
}
