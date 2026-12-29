// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

// ApplicationGraceReadiness retains read-only evidence for the installed grace
// service and enabled timer. It cannot install, load, start or repair anything.
// Refusal permanently invalidates the handle. Close also closes its bus client.
type ApplicationGraceReadiness struct {
	mu         sync.Mutex
	client     *Client
	units      AutomationUnits
	directory  string
	paths      []string
	identities map[string]os.FileInfo
	closed     bool
}

func (c *Client) InspectApplicationGrace(ctx context.Context, units AutomationUnits) (*ApplicationGraceReadiness, error) {
	return c.inspectApplicationGrace(ctx, units, "/etc/systemd/system")
}
func (c *Client) inspectApplicationGrace(ctx context.Context, units AutomationUnits, directory string) (*ApplicationGraceReadiness, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || c.state == nil || c.state.conn == nil || units.digest == "" || len(units.files) != 7 {
		return nil, errManager
	}
	r := &ApplicationGraceReadiness{client: c, units: units, directory: directory, identities: map[string]os.FileInfo{}}
	if r.Revalidate(ctx) != nil {
		return nil, errManager
	}
	return r, nil
}
func (r *ApplicationGraceReadiness) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.client != nil {
		r.client.Close()
	}
}
func (r *ApplicationGraceReadiness) Revalidate(ctx context.Context) error {
	if r == nil {
		return errManager
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	fail := func() error {
		r.closed = true
		if r.client != nil {
			r.client.Close()
		}
		return errManager
	}
	if r.closed || ctx == nil || ctx.Err() != nil || r.client == nil || r.client.state == nil || r.client.state.conn == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := r.client
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return fail()
	}
	if c.verifyOwner(ctx, false) != nil || c.checkEnvironment(ctx) != nil {
		return fail()
	}
	var value dbus.Variant
	if c.state.conn.Object(c.state.owner.Load().(string), managerPath).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "UnitPath").Store(&value) != nil {
		return fail()
	}
	paths, ok := value.Value().([]string)
	if !ok || !validPaths(paths) || !slices.Contains(paths, r.directory) || r.paths != nil && !slices.Equal(paths, r.paths) {
		return fail()
	}
	if r.paths == nil {
		r.paths = slices.Clone(paths)
	}
	if r.checkFiles(ctx) != nil {
		return fail()
	}
	for _, f := range r.units.files[5:] {
		present, err := installedUnitPresent(ctx, c, f.name)
		// A service's previous ownership refusal does not disable its timer.
		// Require current enabled/waiting state for the timer, while retaining
		// the service's exact static definition. Native custody separately
		// holds the shared gate and rejects unfinished dispatch records.
		activeTimer := filepath.Ext(f.name) == ".timer"
		if err != nil || !present || checkAutomationUnit(ctx, c, r.directory, f.name, activeTimer) != nil {
			return fail()
		}
		reload, err := readUnitProperty(ctx, c, f.name, service+".Unit", "NeedDaemonReload")
		if err != nil || !matchesProperty(reload, false) {
			return fail()
		}
	}
	if r.checkFiles(ctx) != nil || c.verifyOwner(ctx, false) != nil || ctx.Err() != nil || c.state.untrusted.Load() {
		return fail()
	}
	return nil
}

// Pin every observed file/directory identity, including the enablement link.
func (r *ApplicationGraceReadiness) pin(path string) error {
	current, err := os.Lstat(path)
	if err != nil {
		return errManager
	}
	if prior, ok := r.identities[path]; ok {
		if !os.SameFile(prior, current) || prior.Mode() != current.Mode() {
			return errManager
		}
	} else {
		r.identities[path] = current
	}
	return nil
}
func (r *ApplicationGraceReadiness) checkFiles(ctx context.Context) error {
	files := r.units.files[5:]
	names := []string{files[0].name, files[1].name}
	link := timerLink(r.directory, names[1])
	for _, directory := range r.paths {
		root, err := os.OpenRoot(directory)
		if errors.Is(err, os.ErrNotExist) {
			if _, pinned := r.identities[directory]; pinned {
				return errManager
			}
			continue
		}
		if err != nil {
			return errManager
		}
		err = r.checkRoot(ctx, root, directory, names, link)
		closeErr := root.Close()
		if err != nil || closeErr != nil {
			return errManager
		}
	}
	return nil
}
func (r *ApplicationGraceReadiness) checkRoot(ctx context.Context, root *os.Root, directory string, names []string, link UnitFileChange) error {
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !hostfs.RootOwnedByCurrentUser(root) || r.pin(directory) != nil || !os.SameFile(info, r.identities[directory]) {
		return errManager
	}
	candidates := []string{"service.d", "timer.d"}
	for _, name := range names {
		candidates = append(candidates, name, name+".d", name+".wants", name+".requires", name+".upholds")
		stem := strings.TrimSuffix(name, filepath.Ext(name))
		for i, b := range stem {
			if b == '-' {
				candidates = append(candidates, stem[:i+1]+filepath.Ext(name)+".d")
			}
		}
	}
	for _, name := range candidates {
		if ctx.Err() != nil {
			return errManager
		}
		if directory == r.directory && slices.Contains(names, name) {
			index := slices.Index(names, name) + 5
			if verifyUnitBytes(root, name, r.units.files[index].data) != nil || r.pin(filepath.Join(directory, name)) != nil {
				return errManager
			}
		} else if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errManager
		}
	}
	dir, err := root.Open(".")
	if err != nil {
		return errManager
	}
	entries, readErr := dir.ReadDir(4097)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 4096 {
		return errManager
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return errManager
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := root.Readlink(name)
			if err != nil || slices.Contains(names, filepath.Base(target)) {
				return errManager
			}
		}
		if strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds") {
			for _, unit := range names {
				path := filepath.Join(directory, name, unit)
				if path == link.Path {
					info, err := root.Lstat(name)
					if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
						return errManager
					}
					child, err := root.OpenRoot(name)
					if err != nil {
						return errManager
					}
					current, statErr := child.Stat(".")
					owned := hostfs.RootOwnedByCurrentUser(child)
					closeErr := child.Close()
					if statErr != nil || !os.SameFile(info, current) || !owned || closeErr != nil || r.pin(filepath.Join(directory, name)) != nil || verifyEnableLinks([]UnitFileChange{link}) != nil || r.pin(path) != nil {
						return errManager
					}
				} else if _, err := root.Lstat(filepath.Join(name, unit)); !errors.Is(err, os.ErrNotExist) {
					return errManager
				}
			}
		}
	}
	// A missing timers.target.wants directory must not pass an empty scan.
	if directory == r.directory && (verifyEnableLinks([]UnitFileChange{link}) != nil || r.pin(link.Path) != nil) {
		return errManager
	}
	return nil
}
