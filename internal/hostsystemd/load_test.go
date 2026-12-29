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
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
)

type definitionBus struct {
	files                                    host.EngineFiles
	directory                                string
	loaded                                   map[string]bool
	refs                                     map[string]int
	authorized                               bool
	failLoad, failRef, dropLoad, badProperty string
	badPath                                  bool
}

func (d *definitionBus) reply(t *testing.T, b *fakeBus, r, m *dbus.Message, method string) *dbus.Message {
	t.Helper()
	if !d.authorized || len(r.Body) != 1 {
		t.Error("load occurred without operation intent")
		return nil
	}
	name, ok := r.Body[0].(string)
	if !ok || !slices.Contains([]string{d.files.ContainerdUnitName(), d.files.UnitName()}, name) {
		t.Error("foreign unit mutation")
		return nil
	}
	m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
	if method == "LoadUnit" {
		if name == d.failLoad {
			m.Type = dbus.TypeError
			m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(busName + ".Error.AccessDenied")
			m.Body = []any{"synthetic-sensitive-load-error"}
		} else {
			if d.loaded[name] {
				t.Error("retried or adopted unit load")
			}
			d.loaded[name] = true
			if name == d.dropLoad {
				return nil
			}
			path := unitPath(name)
			if d.badPath {
				path = dbus.ObjectPath("/foreign/unit")
			}
			m.Body = []any{path}
		}
	} else {
		if !d.loaded[name] {
			t.Error("referenced unloaded unit")
		}
		if name == d.failRef {
			m.Type = dbus.TypeError
			m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(busName + ".Error.AccessDenied")
			m.Body = []any{"synthetic-sensitive-ref-error"}
		} else {
			d.refs[name]++
			m.Body = []any{}
		}
	}
	if len(m.Body) > 0 {
		m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
	}
	return m
}
func (d *definitionBus) property(t *testing.T, r *dbus.Message) dbus.Variant {
	t.Helper()
	for _, name := range []string{d.files.ContainerdUnitName(), d.files.UnitName()} {
		if r.Headers[dbus.FieldPath].Value() != unitPath(name) {
			continue
		}
		if !d.loaded[name] {
			t.Error("queried unloaded definition")
		}
		for _, p := range definitionProperties(d.files, name, d.directory) {
			if p.Interface != r.Body[0] || p.Name != r.Body[1] {
				continue
			}
			if p.Name == d.badProperty {
				switch v := p.Value.(type) {
				case string:
					return dbus.MakeVariant("foreign")
				case bool:
					return dbus.MakeVariant(!v)
				case uint32:
					return dbus.MakeVariant(v + 1)
				case uint64:
					return dbus.MakeVariant(v - 1)
				case int32:
					return dbus.MakeVariant(v + 1)
				case []string:
					return dbus.MakeVariant(append(v, "foreign"))
				case []environmentFile:
					return dbus.MakeVariant([]environmentFile{{Path: "/foreign/env", IgnoreMissing: true}})
				case unitJob:
					return dbus.MakeVariant(unitJob{17, dbus.ObjectPath("/org/freedesktop/systemd1/job/17")})
				case []execCommand:
					return dbus.MakeVariant([]execCommand{{Path: "/foreign/executable", Args: []string{"/foreign/executable"}, Flags: []string{"ignore-failure"}}})
				}
			}
			return dbus.MakeVariant(p.Value)
		}
	}
	t.Error("unknown unit property query")
	return dbus.MakeVariant("unknown")
}

type loadJournal struct {
	revalidations, refuseAt int
	bus                     *fakeBus
	before                  int
	receipts                []LoadReceipt
	refuse, failRecord      bool
	recordHook              func()
	hook                    func()
}

func (j *loadJournal) BeforeLoad(ctx context.Context, digest, manager string) error {
	j.before++
	if j.refuse || ctx.Err() != nil {
		return errors.New("synthetic refusal")
	}
	j.bus.mu.Lock()
	if digest != j.bus.definitions.files.SHA256() || manager != j.bus.owner {
		j.bus.mu.Unlock()
		return errors.New("wrong binding")
	}
	j.bus.definitions.authorized = true
	j.bus.mu.Unlock()
	if j.hook != nil {
		j.hook()
	}
	return nil
}
func (j *loadJournal) RecordLoaded(_ context.Context, r LoadReceipt) error {
	j.receipts = append(j.receipts, r)
	if j.recordHook != nil {
		j.recordHook()
	}
	if j.failRecord {
		return errors.New("synthetic receipt failure")
	}
	return nil
}
func loadFixture(t *testing.T) (Namespace, *fakeBus, *loadJournal) {
	t.Helper()
	b := defaultBus(t)
	c := openFixture(t, b)
	files := fixtureFiles(t)
	n, err := c.DiscoverEmptyNamespace(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	d := &definitionBus{files: files, directory: b.paths[0], loaded: map[string]bool{}, refs: map[string]int{}}
	for name, data := range map[string][]byte{files.ContainerdUnitName(): files.ContainerdUnit(), files.UnitName(): files.ServiceUnit()} {
		if err := os.WriteFile(filepath.Join(d.directory, name), data, 0400); err != nil {
			t.Fatal(err)
		}
	}
	b.mu.Lock()
	b.definitions = d
	b.mu.Unlock()
	return n, b, &loadJournal{bus: b}
}
func TestUnitLoadPinsOnlyApprovedDefinitionsAfterIntent(t *testing.T) {
	n, b, j := loadFixture(t)
	loaded, err := n.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	if j.before != 1 || len(j.receipts) != 2 {
		t.Fatal("missing intent or per-unit evidence")
	}
	for _, r := range j.receipts {
		if !r.Referenced || !r.SettingsVerified || !r.ValidFor(b.definitions.files) {
			t.Fatal("unverified definition receipt")
		}
	}
	if loaded.Revalidate(context.Background()) != nil {
		t.Fatal("loaded definitions could not be revalidated")
	}
	copied := loaded.Receipts()
	copied[0].Manager = "foreign"
	if loaded.Receipts()[0].Manager == "foreign" {
		t.Fatal("mutable receipts escaped")
	}
	ncopy := n
	if _, err := ncopy.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory); err == nil {
		t.Fatal("reloaded existing units")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.definitions.refs[b.definitions.files.UnitName()] != 1 || b.definitions.refs[b.definitions.files.ContainerdUnitName()] != 1 {
		t.Fatal("reference count drift")
	}
	for _, method := range b.calls {
		if strings.Contains(method, "Start") || strings.Contains(method, "Enable") || strings.Contains(method, "Stop") || method == "Reload" {
			t.Fatal("loading crossed into process lifecycle")
		}
	}
}
func TestUnitLoadRefusalsDoNotLoadAnything(t *testing.T) {
	for _, mode := range []string{"approval", "cancellation", "bytes", "override", "loaded", "owner", "receipt context"} {
		t.Run(mode, func(t *testing.T) {
			n, b, j := loadFixture(t)
			d := b.definitions
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "approval":
				j.refuse = true
			case "cancellation":
				cancel()
			case "bytes":
				if err := os.Chmod(filepath.Join(d.directory, d.files.UnitName()), 0600); err != nil {
					t.Fatal(err)
				}
			case "override":
				if err := os.Mkdir(filepath.Join(d.directory, "service.d"), 0700); err != nil {
					t.Fatal(err)
				}
			case "loaded":
				b.mu.Lock()
				d.loaded[d.files.UnitName()] = true
				b.mu.Unlock()
			case "owner":
				b.mu.Lock()
				b.owner = ":1.99"
				b.mu.Unlock()
			case "receipt context":
				j.hook = cancel
			}
			if _, err := n.loadInstalled(ctx, d.files, j, d.directory); err == nil {
				t.Fatal("unsafe definition load admitted")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, method := range b.calls {
				if method == "LoadUnit" || method == "RefUnit" {
					t.Fatal("refusal reached manager mutation")
				}
			}
		})
	}
}
func TestUnitLoadPreservesPartialEvidenceAndDoesNotRetry(t *testing.T) {
	for _, mode := range []string{"second denied", "reference denied", "receipt failure", "lost response", "wrong path"} {
		t.Run(mode, func(t *testing.T) {
			n, b, j := loadFixture(t)
			d := b.definitions
			switch mode {
			case "second denied":
				d.failLoad = d.files.UnitName()
			case "reference denied":
				d.failRef = d.files.ContainerdUnitName()
			case "receipt failure":
				j.failRecord = true
			case "lost response":
				d.dropLoad = d.files.ContainerdUnitName()
			case "wrong path":
				d.badPath = true
			}
			if _, err := n.loadInstalled(context.Background(), d.files, j, d.directory); err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failure accepted or raw diagnostic leaked")
			}
			if mode == "second denied" && (len(j.receipts) != 1 || !j.receipts[0].SettingsVerified) {
				t.Fatal("lost first unit evidence")
			}
			if mode == "reference denied" && (len(j.receipts) != 1 || j.receipts[0].Referenced || j.receipts[0].SettingsVerified) {
				t.Fatal("overstated partial reference outcome")
			}
			if _, err := n.loadInstalled(context.Background(), d.files, j, d.directory); err == nil {
				t.Fatal("retried ambiguous manager outcome")
			}
		})
	}
}
func TestUnitLoadRejectsEffectiveSettingDrift(t *testing.T) {
	for _, property := range []string{"FragmentPath", "Names", "DropInPaths", "Job", "ActiveState", "User", "Group", "DynamicUser", "UMask", "RuntimeDirectory", "StateDirectory", "ExecStartEx", "ExecStartPreEx", "Environment", "EnvironmentFiles", "PassEnvironment", "PAMName", "UnsetEnvironment", "MainPID", "TimeoutStartUSec", "LimitCORE", "Delegate"} {
		t.Run(property, func(t *testing.T) {
			n, b, j := loadFixture(t)
			d := b.definitions
			d.badProperty = property
			if _, err := n.loadInstalled(context.Background(), d.files, j, d.directory); err == nil {
				t.Fatal("effective definition drift accepted")
			}
			if len(j.receipts) != 1 || !j.receipts[0].Referenced || j.receipts[0].SettingsVerified {
				t.Fatal("missing or overstated failed-setting receipt")
			}
		})
	}
}
func TestLoadedDefinitionRevalidationDetectsDriftAndSharedClose(t *testing.T) {
	n, b, j := loadFixture(t)
	d := b.definitions
	loaded, err := n.loadInstalled(context.Background(), d.files, j, d.directory)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	d.badProperty = "ExecStartEx"
	b.mu.Unlock()
	if loaded.Revalidate(context.Background()) == nil {
		t.Fatal("accepted changed loaded command")
	}
	copy := *loaded
	copy.Close()
	if loaded.Revalidate(context.Background()) == nil {
		t.Fatal("copied handle reconnected")
	}
}

func (j *loadJournal) Revalidate(ctx context.Context) error {
	j.revalidations++
	if j.revalidations == j.refuseAt {
		return errors.New("synthetic changed operation")
	}
	return ctx.Err()
}
func TestLoadRevalidatesOperationBeforeEveryManagerMutation(t *testing.T) {
	for _, stop := range []int{1, 2, 3, 4} {
		t.Run(fmt.Sprint(stop), func(t *testing.T) {
			n, b, j := loadFixture(t)
			d := b.definitions
			j.refuseAt = stop
			if _, err := n.loadInstalled(context.Background(), d.files, j, d.directory); err == nil {
				t.Fatal("changed operation continued")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			mutations := 0
			for _, method := range b.calls {
				if method == "LoadUnit" || method == "RefUnit" {
					mutations++
				}
			}
			if mutations != stop-1 {
				t.Fatal("mutation occurred beyond revoked operation boundary")
			}
			if stop%2 == 0 {
				last := j.receipts[len(j.receipts)-1]
				if last.Referenced || last.SettingsVerified {
					t.Fatal("overstated unreferenced unit")
				}
			}
		})
	}
}
