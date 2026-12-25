// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// LoadAuthority is supplied by the exclusive installed host operation. It must
// reverify file custody, consume approval and fsync intent before BeforeLoad
// returns. Revalidate freshly checks custody/approval before every manager
// mutation. RecordLoaded preserves even a known but incompletely verified result.
// Neither callback may call the systemd client. Loading never authorizes start.
type LoadAuthority interface {
	BeforeLoad(context.Context, string, string) error
	Revalidate(context.Context) error
	RecordLoaded(context.Context, LoadReceipt) error
}
type LoadReceipt struct {
	Schema           string    `json:"schema"`
	EngineSHA256     string    `json:"engineSHA256"`
	Manager          string    `json:"manager"`
	Unit             string    `json:"unit"`
	ObjectPath       string    `json:"objectPath"`
	Referenced       bool      `json:"referenced"`
	SettingsVerified bool      `json:"settingsVerified"`
	ObservedAt       time.Time `json:"observedAt"`
}

// ValidFor validates receipt bindings only; it does not prove a provider event.
func (r LoadReceipt) ValidFor(files host.EngineFiles) bool {
	return r.Schema == "HostUnitLoadV1" && files.SHA256() != "" && r.EngineSHA256 == files.SHA256() && len(r.Manager) <= 128 && uniqueName.MatchString(r.Manager) && (r.Unit == files.UnitName() || r.Unit == files.ContainerdUnitName()) && r.ObjectPath == string(unitPath(r.Unit)) && !r.ObservedAt.IsZero() && r.ObservedAt.Location() == time.UTC && (!r.SettingsVerified || r.Referenced)
}

// LoadedUnits retains references through this exact bus connection. It does not
// certify binary provenance, mounted disks, host identity, or running isolation.
type LoadedUnits struct {
	identities      map[string]os.FileInfo
	referenceFailed *atomic.Bool
	namespace       Namespace
	files           host.EngineFiles
	directory       string
	receipts        []LoadReceipt
	startAttempted  *atomic.Bool
	bootAttempted   *atomic.Bool
}

func (l *LoadedUnits) Receipts() []LoadReceipt {
	if l == nil {
		return nil
	}
	return slices.Clone(l.receipts)
}
func (l *LoadedUnits) Close() {
	if l != nil {
		l.namespace.client.Close()
	}
}

// LoadInstalled consumes the pre-install namespace and loads only its two fixed
// installed definitions. No reload, enable, start, stop, replacement or retry.
// RefUnit is tracked by the caller's bus identity and ends on disconnect.
func (n Namespace) LoadInstalled(ctx context.Context, files host.EngineFiles, authority LoadAuthority) (*LoadedUnits, error) {
	return n.loadInstalled(ctx, files, authority, "/etc/systemd/system")
}
func (n Namespace) loadInstalled(ctx context.Context, files host.EngineFiles, authority LoadAuthority, directory string) (*LoadedUnits, error) {
	if ctx == nil || n.client == nil || n.client.state == nil || authority == nil || n.digest == "" || n.digest != files.SHA256() || !slices.Equal(n.names, []string{files.ContainerdUnitName(), files.UnitName()}) {
		return nil, errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := n.client
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, errManager
	}
	if n.installedState(ctx, files, directory) != nil || n.absentUnits(ctx, n.names) != nil {
		return nil, errManager
	}
	owner := c.state.owner.Load().(string)
	if authority.BeforeLoad(ctx, n.digest, owner) != nil {
		return nil, errManager
	}
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	loaded := &LoadedUnits{namespace: n, files: files, directory: directory, startAttempted: new(atomic.Bool), bootAttempted: new(atomic.Bool)}
	obj := c.state.conn.Object(owner, managerPath)
	for i, name := range n.names {
		if n.installedState(ctx, files, directory) != nil || n.absentUnits(ctx, n.names[i:]) != nil {
			return nil, errManager
		}
		if authority.Revalidate(ctx) != nil {
			return nil, errManager
		}
		var object dbus.ObjectPath
		if obj.CallWithContext(ctx, manager+".LoadUnit", dbus.FlagNoAutoStart, name).Store(&object) != nil || object != unitPath(name) || c.state.untrusted.Load() {
			return nil, errManager
		}
		referenced := false
		if ctx.Err() == nil && c.verifyOwner(ctx, false) == nil && authority.Revalidate(ctx) == nil {
			call := obj.CallWithContext(ctx, manager+".RefUnit", dbus.FlagNoAutoStart, name)
			referenced = call.Err == nil && len(call.Body) == 0 && !c.state.untrusted.Load()
		}
		verified := referenced && checkDefinition(ctx, c, files, name, directory) == nil && n.installedState(ctx, files, directory) == nil
		receipt := LoadReceipt{"HostUnitLoadV1", n.digest, owner, name, string(object), referenced, verified, walltime.Now()}
		recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		err := authority.RecordLoaded(recordCtx, receipt)
		recordCancel()
		if err != nil || !verified {
			return nil, errManager
		}
		loaded.receipts = append(loaded.receipts, receipt)
	}
	if ctx.Err() != nil || c.verifyOwner(ctx, false) != nil {
		return nil, errManager
	}
	good = true
	return loaded, nil
}
func (n Namespace) absentUnits(ctx context.Context, names []string) error {
	c := n.client
	obj := c.state.conn.Object(c.state.owner.Load().(string), managerPath)
	for _, name := range names {
		err := obj.CallWithContext(ctx, manager+".GetUnit", dbus.FlagNoAutoStart, name).Err
		var remote dbus.Error
		if !errors.As(err, &remote) || remote.Name != service+".NoSuchUnit" {
			return errManager
		}
	}
	if c.state.untrusted.Load() || ctx.Err() != nil {
		return errManager
	}
	return nil
}
func (n Namespace) installedState(ctx context.Context, files host.EngineFiles, directory string) error {
	return n.installedBootState(ctx, files, directory, false)
}
func (n Namespace) installedBootState(ctx context.Context, files host.EngineFiles, directory string, enabled bool) error {
	c := n.client
	if c.verifyOwner(ctx, false) != nil || c.checkEnvironment(ctx) != nil {
		return errManager
	}
	obj := c.state.conn.Object(c.state.owner.Load().(string), managerPath)
	var value dbus.Variant
	if obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "UnitPath").Store(&value) != nil {
		return errManager
	}
	paths, ok := value.Value().([]string)
	if !ok || !slices.Equal(paths, n.paths) || !slices.Contains(paths, directory) {
		return errManager
	}
	var listed []unitFile
	if obj.CallWithContext(ctx, manager+".ListUnitFilesByPatterns", dbus.FlagNoAutoStart, []string{}, n.names).Store(&listed) != nil || len(listed) != 2 {
		return errManager
	}
	expected := map[string]string{filepath.Join(directory, files.ContainerdUnitName()): "static", filepath.Join(directory, files.UnitName()): "disabled"}
	if enabled {
		expected[filepath.Join(directory, files.UnitName())] = "enabled"
	}
	for _, file := range listed {
		state, ok := expected[file.Path]
		if !ok || state != file.State {
			return errManager
		}
		delete(expected, file.Path)
	}
	allowed := map[string][]byte{filepath.Join(directory, files.ContainerdUnitName()): files.ContainerdUnit(), filepath.Join(directory, files.UnitName()): files.ServiceUnit()}
	var link *UnitFileChange
	if enabled {
		v := engineBootLink(directory, files.UnitName())
		link = &v
	}
	if verifyUnitFilesWithBootLink(ctx, paths, n.names, allowed, link) != nil {
		return errManager
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return errManager
	}
	defer func() { _ = root.Close() }()
	for path, data := range allowed {
		if verifyUnitBytes(root, filepath.Base(path), data) != nil {
			return errManager
		}
	}
	if ctx.Err() != nil || c.state.untrusted.Load() || c.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}
func unitPath(name string) dbus.ObjectPath {
	result := "/org/freedesktop/systemd1/unit/"
	for _, b := range []byte(name) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
			result += string(b)
		} else {
			result += fmt.Sprintf("_%02x", b)
		}
	}
	return dbus.ObjectPath(result)
}
func (l *LoadedUnits) Revalidate(ctx context.Context) (err error) {
	defer func() {
		if err != nil && l != nil && l.referenceFailed != nil {
			l.referenceFailed.Store(true)
			l.Close()
		}
	}()
	if l == nil || ctx == nil || l.namespace.client == nil || len(l.receipts) != 2 {
		return errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := l.namespace.client
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return errManager
	}
	if l.checkIdentities() != nil || l.namespace.installedState(ctx, l.files, l.directory) != nil {
		return errManager
	}
	for _, name := range l.namespace.names {
		var object dbus.ObjectPath
		if c.state.conn.Object(c.state.owner.Load().(string), managerPath).CallWithContext(ctx, manager+".GetUnit", dbus.FlagNoAutoStart, name).Store(&object) != nil || object != unitPath(name) || checkDefinition(ctx, c, l.files, name, l.directory) != nil {
			return errManager
		}
	}
	if ctx.Err() != nil || l.checkIdentities() != nil || c.state.untrusted.Load() || c.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}
