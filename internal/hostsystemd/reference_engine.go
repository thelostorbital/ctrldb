// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ReferenceInstalledEngine obtains new connection-owned references to exactly
// the installed, inactive engine definitions. This is for verified boot or
// maintenance of an existing installation, never installation or adoption by
// name. The authority must independently prove original host/file custody,
// current permission and exclusion, and durably record intent. This operation
// neither starts nor enables services; StartUnits requires separate authority.
// Failure closes the connection and preserves all recorded partial outcomes.
func (c *Client) ReferenceInstalledEngine(ctx context.Context, files host.EngineFiles, a LoadAuthority) (*LoadedUnits, error) {
	return c.referenceInstalledEngine(ctx, files, a, "/etc/systemd/system")
}
func (c *Client) referenceInstalledEngine(ctx context.Context, files host.EngineFiles, a LoadAuthority, directory string) (*LoadedUnits, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || c.state == nil || c.state.conn == nil || a == nil || files.SHA256() == "" || !c.state.referenceAttempted.CompareAndSwap(false, true) {
		return nil, errManager
	}
	// Boot and maintenance authorities re-read the live cloud lock before each
	// manager effect. Bound the complete reference sequence independently of
	// the ten-second per-call/receipt limits.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, errManager
	}
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if c.verifyOwner(ctx, false) != nil {
		return nil, errManager
	}
	owner := c.state.owner.Load().(string)
	obj := c.state.conn.Object(owner, managerPath)
	var paths dbus.Variant
	if obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "UnitPath").Store(&paths) != nil {
		return nil, errManager
	}
	search, ok := paths.Value().([]string)
	if !ok || !validPaths(search) {
		return nil, errManager
	}
	n := Namespace{client: c, digest: files.SHA256(), names: []string{files.ContainerdUnitName(), files.UnitName()}, paths: search}
	if n.installedState(ctx, files, directory) != nil {
		return nil, errManager
	}
	loaded := &LoadedUnits{namespace: n, files: files, directory: directory, startAttempted: new(atomic.Bool), bootAttempted: new(atomic.Bool), identities: map[string]os.FileInfo{}, referenceFailed: new(atomic.Bool)}
	for _, name := range n.names {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, errManager
		}
		loaded.identities[path] = info
		present, err := installedUnitPresent(ctx, c, name)
		if err != nil || present && checkDefinition(ctx, c, files, name, directory) != nil {
			return nil, errManager
		}
	}
	if loaded.checkIdentities() != nil || n.installedState(ctx, files, directory) != nil || a.BeforeLoad(ctx, n.digest, owner) != nil {
		return nil, errManager
	}
	for _, name := range n.names {
		if loaded.checkIdentities() != nil || n.installedState(ctx, files, directory) != nil || a.Revalidate(ctx) != nil {
			return nil, errManager
		}
		present, err := installedUnitPresent(ctx, c, name)
		if err != nil {
			return nil, errManager
		}
		if loaded.checkIdentities() != nil || n.installedState(ctx, files, directory) != nil {
			return nil, errManager
		}
		if !present {
			var path dbus.ObjectPath
			if obj.CallWithContext(ctx, manager+".LoadUnit", dbus.FlagNoAutoStart, name).Store(&path) != nil || path != unitPath(name) || c.state.untrusted.Load() {
				return nil, errManager
			}
		}
		// Verify parsed inactivity and all settings before taking a reference. A
		// manager-loaded unit is acceptable only with these exact current settings.
		verified := checkDefinition(ctx, c, files, name, directory) == nil && loaded.checkIdentities() == nil && n.installedState(ctx, files, directory) == nil
		referenced := false
		if verified && a.Revalidate(ctx) == nil && loaded.checkIdentities() == nil && n.installedState(ctx, files, directory) == nil && checkDefinition(ctx, c, files, name, directory) == nil && c.verifyOwner(ctx, false) == nil {
			call := obj.CallWithContext(ctx, manager+".RefUnit", dbus.FlagNoAutoStart, name)
			referenced = call.Err == nil && len(call.Body) == 0 && !c.state.untrusted.Load()
		}
		verified = referenced && loaded.checkIdentities() == nil && n.installedState(ctx, files, directory) == nil && checkDefinition(ctx, c, files, name, directory) == nil
		receipt := LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: n.digest, Manager: owner, Unit: name, ObjectPath: string(unitPath(name)), Referenced: referenced, SettingsVerified: verified, ObservedAt: walltime.Now()}
		recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		recordErr := a.RecordLoaded(recordCtx, receipt)
		recordCancel()
		if recordErr != nil || !verified {
			return nil, errManager
		}
		loaded.receipts = append(loaded.receipts, receipt)
	}
	if ctx.Err() != nil || a.Revalidate(ctx) != nil || loaded.checkIdentities() != nil || n.installedState(ctx, files, directory) != nil {
		return nil, errManager
	}
	for _, name := range n.names {
		if checkDefinition(ctx, c, files, name, directory) != nil {
			return nil, errManager
		}
	}
	if loaded.checkIdentities() != nil || n.installedState(ctx, files, directory) != nil {
		return nil, errManager
	}
	good = true
	return loaded, nil
}

func installedUnitPresent(ctx context.Context, c *Client, name string) (bool, error) {
	var path dbus.ObjectPath
	err := c.state.conn.Object(c.state.owner.Load().(string), managerPath).CallWithContext(ctx, manager+".GetUnit", dbus.FlagNoAutoStart, name).Store(&path)
	if err == nil {
		if path == unitPath(name) {
			return true, nil
		}
		return false, errManager
	}
	var remote dbus.Error
	if errors.As(err, &remote) && remote.Name == service+".NoSuchUnit" && ctx.Err() == nil && !c.state.untrusted.Load() {
		return false, nil
	}
	return false, errManager
}

// Newly referenced existing definitions retain inode identity through start.
// Initial provisioning retains stronger custody through its install authority.
func (l *LoadedUnits) checkIdentities() error {
	if l == nil || l.referenceFailed != nil && l.referenceFailed.Load() {
		return errManager
	}
	if l.identities == nil {
		return nil
	}
	if len(l.identities) != 2 {
		return errManager
	}
	for path, original := range l.identities {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(original, current) || original.Mode() != current.Mode() {
			return errManager
		}
	}
	return nil
}
