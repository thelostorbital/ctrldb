// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// BootEnableAuthority must verify the approved normal-operation handoff,
// current exclusive ownership, original unit/runtime/disk custody and completed
// protection. BeforeEnable persists intent; RecordEnableResult preserves even
// an ambiguous dispatch, and RecordBootVerified persists independent readback.
// Callbacks must not call this systemd connection. Enabling alone is neither
// reboot-safety proof nor authorization to release the host/environment claim.
type BootEnableAuthority interface {
	BeforeEnable(context.Context, BootEnableReceipt) error
	Revalidate(context.Context) error
	RecordEnableResult(context.Context, BootEnableReceipt) error
	RecordBootVerified(context.Context, BootEnableReceipt) error
}

type UnitFileChange struct {
	Type   string `json:"type"`
	Path   string `json:"path"`
	Source string `json:"source"`
}
type BootEnableReceipt struct {
	Schema          string         `json:"schema"`
	EngineSHA256    string         `json:"engineSHA256"`
	Manager         string         `json:"manager"`
	Unit            string         `json:"unit"`
	Change          UnitFileChange `json:"change"`
	Dispatched      bool           `json:"dispatched"`
	ReplyAccepted   bool           `json:"replyAccepted"`
	EnabledVerified bool           `json:"enabledVerified"`
	ObservedAt      time.Time      `json:"observedAt"`
}

// BootEnabledUnits preserves this process's original running invocations after
// the one permitted enablement transition. It cannot be reconstructed from a
// receipt. Old RunningUnits checks still require the disabled bootstrap state.
type BootEnabledUnits struct {
	running      *RunningUnits
	unitIdentity os.FileInfo
	linkIdentity os.FileInfo
	receipt      BootEnableReceipt
}

func engineBootLink(directory, unit string) UnitFileChange {
	return UnitFileChange{"symlink", filepath.Join(directory, "multi-user.target.wants", unit), filepath.Join(directory, unit)}
}

// EnableAtBoot calls EnableUnitFiles once with runtime=false and force=false.
// It does not reload, start, restart, stop, disable, or replace anything. Any
// failure closes this bus handle, preserves effects, and forbids another attempt
// including through a copied handle. See systemd v255's systemd1 Manager API.
func (r *RunningUnits) EnableAtBoot(ctx context.Context, a BootEnableAuthority) (*BootEnabledUnits, BootEnableReceipt, error) {
	var receipt BootEnableReceipt
	if ctx == nil || ctx.Err() != nil || a == nil || r == nil || r.loaded == nil || r.loaded.bootAttempted == nil || !r.loaded.bootAttempted.CompareAndSwap(false, true) {
		return nil, receipt, errManager
	}
	l := r.loaded
	c := l.namespace.client
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if r.Revalidate(ctx) != nil {
		return nil, receipt, errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, receipt, errManager
	}
	receipt = BootEnableReceipt{Schema: "HostEngineBootEnableV1", EngineSHA256: l.files.SHA256(), Manager: c.state.owner.Load().(string), Unit: l.files.UnitName(), Change: engineBootLink(l.directory, l.files.UnitName()), ObservedAt: walltime.Now()}
	identity, err := os.Lstat(receipt.Change.Source)
	if err != nil || checkBootDirectory(l.directory, true) != nil || l.checkStartState(ctx, r.receipts) != nil || a.BeforeEnable(ctx, receipt) != nil || a.Revalidate(ctx) != nil || l.checkStartState(ctx, r.receipts) != nil || checkBootDirectory(l.directory, true) != nil || ctx.Err() != nil {
		return nil, receipt, errManager
	}
	current, statErr := os.Lstat(receipt.Change.Source)
	if statErr != nil || !os.SameFile(identity, current) || ctx.Err() != nil {
		return nil, receipt, errManager
	}
	receipt.Dispatched = true
	var carriesInstallInfo bool
	var changes []UnitFileChange
	call := c.state.conn.Object(receipt.Manager, managerPath).CallWithContext(ctx, manager+".EnableUnitFiles", dbus.FlagNoAutoStart, []string{receipt.Unit}, false, false)
	receipt.ReplyAccepted = call.Store(&carriesInstallInfo, &changes) == nil && carriesInstallInfo && len(changes) == 1 && changes[0] == receipt.Change && !c.state.untrusted.Load()
	receipt.ObservedAt = walltime.Now()
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	err = a.RecordEnableResult(recordCtx, receipt)
	recordCancel()
	if err != nil || !receipt.ReplyAccepted || ctx.Err() != nil {
		return nil, receipt, errManager
	}
	linkIdentity, err := os.Lstat(receipt.Change.Path)
	if err != nil || linkIdentity.Mode()&os.ModeSymlink == 0 {
		return nil, receipt, errManager
	}
	enabled := &BootEnabledUnits{running: r, unitIdentity: identity, linkIdentity: linkIdentity, receipt: receipt}
	if enabled.check(ctx) != nil || a.Revalidate(ctx) != nil || enabled.check(ctx) != nil {
		return nil, receipt, errManager
	}
	receipt.EnabledVerified = true
	receipt.ObservedAt = walltime.Now()
	if a.RecordBootVerified(ctx, receipt) != nil || a.Revalidate(ctx) != nil || ctx.Err() != nil || enabled.check(ctx) != nil {
		return nil, receipt, errManager
	}
	enabled.receipt = receipt
	good = true
	return enabled, receipt, nil
}

func (e *BootEnabledUnits) check(ctx context.Context) error {
	r := e.running
	l := r.loaded
	c := l.namespace.client
	if ctx.Err() != nil || l.namespace.installedBootState(ctx, l.files, l.directory, true) != nil {
		return errManager
	}
	info, err := os.Lstat(e.receipt.Change.Source)
	if err != nil || !os.SameFile(info, e.unitIdentity) {
		return errManager
	}
	link, err := os.Lstat(e.receipt.Change.Path)
	if err != nil || !os.SameFile(link, e.linkIdentity) {
		return errManager
	}
	for i, unit := range l.namespace.names {
		pid, invocation, err := checkRunningBootDefinition(ctx, c, l.files, unit, l.directory, true)
		if err != nil || unit != r.receipts[i].Unit || pid != r.receipts[i].MainPID || invocation != r.receipts[i].InvocationID {
			return errManager
		}
	}
	if ctx.Err() != nil || c.state.untrusted.Load() || c.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}
func (e *BootEnabledUnits) Revalidate(ctx context.Context) error {
	if e == nil || e.running == nil || e.unitIdentity == nil || e.linkIdentity == nil || !e.receipt.EnabledVerified || ctx == nil {
		return errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := e.running.loaded.namespace.client
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return errManager
	}
	return e.check(ctx)
}
func (e *BootEnabledUnits) Close() {
	if e != nil && e.running != nil {
		e.running.Close()
	}
}

func checkBootDirectory(directory string, absentOK bool) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return errManager
	}
	defer func() { _ = root.Close() }()
	if !hostfs.RootOwnedByCurrentUser(root) {
		return errManager
	}
	const name = "multi-user.target.wants"
	info, err := root.Lstat(name)
	if os.IsNotExist(err) && absentOK {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return errManager
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return errManager
	}
	defer func() { _ = child.Close() }()
	current, err := child.Stat(".")
	if err != nil || !os.SameFile(info, current) || !hostfs.RootOwnedByCurrentUser(child) {
		return errManager
	}
	return nil
}
func verifyBootLink(link UnitFileChange) error {
	directory := filepath.Dir(link.Source)
	if link != engineBootLink(directory, filepath.Base(link.Source)) || checkBootDirectory(directory, false) != nil {
		return errManager
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return errManager
	}
	defer func() { _ = root.Close() }()
	name := filepath.Join("multi-user.target.wants", filepath.Base(link.Source))
	info, err := root.Lstat(name)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return errManager
	}
	target, err := root.Readlink(name)
	if err != nil || target != link.Source {
		return errManager
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, after) {
		return errManager
	}
	return nil
}
