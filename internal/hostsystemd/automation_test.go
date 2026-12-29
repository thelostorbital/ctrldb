// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

// automationBus answers only for the rendered automation units; every other
// request falls through to the strict engine fixture.
type automationBus struct {
	units           AutomationUnits
	loaded, enabled map[string]bool
	started         []string
	enableCalls     int
	fault           string
	cancel          context.CancelFunc
}

func (a *automationBus) owns(name string) bool { return slices.Contains(a.units.Names(), name) }
func (a *automationBus) reply(t *testing.T, b *fakeBus, r, m *dbus.Message, method string) (*dbus.Message, bool) {
	t.Helper()
	m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
	finish := func() (*dbus.Message, bool) {
		m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
		return m, true
	}
	switch method {
	case "GetUnit", "LoadUnit", "StartUnit":
		name, _ := r.Body[0].(string)
		if !a.owns(name) {
			return nil, false
		}
		switch method {
		case "GetUnit":
			if a.loaded[name] || a.fault == "loaded elsewhere" {
				m.Body = []any{unitPath(name)}
				return finish()
			}
			m.Type = dbus.TypeError
			m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(service + ".NoSuchUnit")
			m.Body = []any{"synthetic"}
		case "LoadUnit":
			if _, err := os.Lstat(filepath.Join(b.definitions.directory, name)); err != nil {
				t.Error("unit loaded before its file was written")
			}
			a.loaded[name] = true
			m.Body = []any{unitPath(name)}
		case "StartUnit":
			if filepath.Ext(name) != ".timer" || !a.enabled[name] || r.Body[1] != "fail" {
				t.Error("started a service or an unenabled timer")
			}
			a.started = append(a.started, name)
			m.Body = []any{dbus.ObjectPath("/org/freedesktop/systemd1/job/" + map[string]string{".timer": "77"}[filepath.Ext(name)])}
		}
		return finish()
	case "EnableUnitFiles":
		names, ok := r.Body[0].([]string)
		if !ok || !slices.Equal(names, a.units.Enabled()) {
			return nil, false
		}
		a.enableCalls++
		if r.Body[1] != false || r.Body[2] != false {
			t.Error("enablement must be persistent and never forced")
		}
		changes := []UnitFileChange{}
		for i, link := range a.units.links(b.definitions.directory) {
			if err := os.MkdirAll(filepath.Dir(link.Path), 0755); err != nil {
				t.Fatal(err)
			}
			target := link.Source
			if a.fault == "wrong link" {
				target = "/foreign/unit.timer"
			}
			if err := os.Symlink(target, link.Path); err != nil {
				t.Fatal(err)
			}
			a.enabled[names[i]] = true
			changes = append(changes, link)
		}
		if a.fault == "extra change" {
			changes = append(changes, changes[0])
		}
		if a.cancel != nil {
			a.cancel()
		}
		m.Body = []any{true, changes}
		if a.fault == "lost reply" {
			return nil, true
		}
		return finish()
	case "Get":
		path, _ := r.Headers[dbus.FieldPath].Value().(dbus.ObjectPath)
		for _, name := range a.units.Names() {
			if path != unitPath(name) {
				continue
			}
			value := a.property(b, name, r.Body[1].(string))
			m.Body = []any{value}
			return finish()
		}
	}
	return nil, false
}
func (a *automationBus) property(b *fakeBus, name, property string) dbus.Variant {
	timer := filepath.Ext(name) == ".timer" || strings.HasSuffix(name, "-boot.service")
	switch property {
	case "Id":
		return dbus.MakeVariant(name)
	case "LoadState":
		return dbus.MakeVariant("loaded")
	case "FragmentPath":
		if a.fault == "foreign fragment" {
			return dbus.MakeVariant("/run/systemd/system/" + name)
		}
		return dbus.MakeVariant(filepath.Join(b.definitions.directory, name))
	case "DropInPaths":
		if a.fault == "drop-in" {
			return dbus.MakeVariant([]string{"/run/systemd/system/" + name + ".d/override.conf"})
		}
		return dbus.MakeVariant([]string{})
	case "NeedDaemonReload":
		return dbus.MakeVariant(a.fault == "daemon reload")
	case "Transient":
		return dbus.MakeVariant(false)
	case "UnitFileState":
		if !timer {
			return dbus.MakeVariant("static")
		}
		if a.enabled[name] {
			return dbus.MakeVariant("enabled")
		}
		return dbus.MakeVariant("disabled")
	case "ActiveState":
		if !timer && a.fault == "service failed" {
			return dbus.MakeVariant("failed")
		}
		if slices.Contains(a.started, name) && a.fault != "timer inactive" {
			return dbus.MakeVariant("active")
		}
		return dbus.MakeVariant("inactive")
	case "SubState":
		if !timer && a.fault == "service failed" {
			return dbus.MakeVariant("failed")
		}
		if slices.Contains(a.started, name) && a.fault != "timer inactive" {
			return dbus.MakeVariant("waiting")
		}
		return dbus.MakeVariant("dead")
	}
	return dbus.MakeVariant("unexpected")
}

type automationJournal struct {
	fault   string
	intents []AutomationReceipt
	records []AutomationReceipt
}

func (j *automationJournal) BeforeAutomation(_ context.Context, r AutomationReceipt) error {
	j.intents = append(j.intents, r)
	if j.fault == "intent" || len(r.Written) != 0 || r.Verified {
		return errors.New("refused")
	}
	return nil
}
func (j *automationJournal) Revalidate(ctx context.Context) error {
	if j.fault == "authority" && len(j.records) > 0 {
		return errors.New("claim lost")
	}
	return ctx.Err()
}
func (j *automationJournal) RecordAutomation(ctx context.Context, r AutomationReceipt) error {
	if ctx.Err() != nil {
		return errors.New("record context canceled")
	}
	j.records = append(j.records, r)
	return nil
}

func automationFixture(t *testing.T) (*RunningUnits, *fakeBus, AutomationUnits) {
	t.Helper()
	l, b, j := startupFixture(t)
	r, err := l.StartUnits(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	units, err := RenderAutomation(r.loaded.files.StackDirectory(), r.loaded.files.DataMount(), strings.Repeat("b", 64), strings.Repeat("c", 64), testBackupSchedule)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.automation = &automationBus{units: units, loaded: map[string]bool{}, enabled: map[string]bool{}}
	b.mu.Unlock()
	return r, b, units
}

func TestRenderAutomationBindsReleaseAndPin(t *testing.T) {
	units, err := RenderAutomation("/opt/ctrldb-example", "/srv/example-data", strings.Repeat("b", 64), strings.Repeat("c", 64), testBackupSchedule)
	if err != nil || len(units.SHA256()) != 64 || !slices.Equal(units.Names(), []string{"ctrldb-example-boot.service", "ctrldb-example-health.service", "ctrldb-example-health.timer", "ctrldb-example-backup.service", "ctrldb-example-backup.timer", "ctrldb-example-application-grace.service", "ctrldb-example-application-grace.timer"}) || !slices.Equal(units.Enabled(), []string{"ctrldb-example-boot.service", "ctrldb-example-health.timer", "ctrldb-example-backup.timer", "ctrldb-example-application-grace.timer"}) {
		t.Fatal("render", err, units.Names())
	}
	guard := string(units.files[0].data)
	start := "ExecStart=/opt/ctrldb-example/.release-" + strings.Repeat("b", 64) + "/ctrldb-agent boot-start --stack /opt/ctrldb-example --session-key-sha256 " + strings.Repeat("c", 64) + "\n"
	if !strings.Contains(guard, start) || strings.Count(guard, "ExecStart=") != 1 || strings.Contains(guard, "/usr/bin/systemctl") || strings.Contains(guard, "inspect-boot") || !strings.Contains(guard, "Type=oneshot\n") || !strings.Contains(guard, "RequiresMountsFor=/opt/ctrldb-example /srv/example-data\n") || !strings.Contains(guard, "WantedBy=multi-user.target\n") || !strings.Contains(guard, "ProtectSystem=strict\nReadWritePaths=/opt/ctrldb-example /srv/example-data\n") {
		t.Fatal("boot guard does not retain one native startup", guard)
	}

	for _, f := range units.files[1:] {
		text := string(f.data)
		switch filepath.Ext(f.name) {
		case ".service":
			writable := "automation"
			if strings.HasSuffix(f.name, "-application-grace.service") {
				writable = "application-grace-work"
				if !strings.Contains(text, "/ctrldb-agent application-grace --stack ") || !strings.Contains(text, "TimeoutStartSec=120\n") {
					t.Fatal("grace service command or deadline changed")
				}
			}
			if !strings.Contains(text, "ExecStart=/opt/ctrldb-example/.release-"+strings.Repeat("b", 64)+"/ctrldb-agent ") || !strings.Contains(text, "--session-key-sha256 "+strings.Repeat("c", 64)+"\n") || !strings.Contains(text, "Type=oneshot\n") || strings.Contains(text, "[Install]") || !strings.Contains(text, "ReadWritePaths=/opt/ctrldb-example/"+writable+" /srv/example-data\n") {
				t.Fatal("service not bound to release, pin and timer-only start", f.name)
			}
		case ".timer":
			if !strings.Contains(text, "WantedBy=timers.target\n") {
				t.Fatal("timer not installable", f.name)
			}
		}
	}
	if !strings.Contains(string(units.files[4].data), "OnCalendar=*-*-* 01:00:00 UTC\nRandomizedDelaySec=600\n") || !strings.Contains(string(units.files[4].data), "Persistent=true\n") || !strings.Contains(string(units.files[2].data), "OnCalendar=*:0/5\n") {
		t.Fatal("schedules")
	}
	if !strings.Contains(string(units.files[6].data), "OnBootSec=3min\nOnUnitInactiveSec=1min\nAccuracySec=5s\nPersistent=false\n") {
		t.Fatal("grace observation cadence or restart behavior changed")
	}
	for _, bad := range [][4]string{{"/tmp/ctrldb", "/srv/example-data", strings.Repeat("b", 64), strings.Repeat("c", 64)}, {"/opt/ctrldb-example", "/opt/ctrldb-example/data", strings.Repeat("b", 64), strings.Repeat("c", 64)}, {"/opt/ctrldb-example", "/srv/example-data", "short", strings.Repeat("c", 64)}, {"/opt/ctrldb-example", "/srv/example-data", strings.Repeat("b", 64), "bad pin"}} {
		if _, err := RenderAutomation(bad[0], bad[1], bad[2], bad[3], testBackupSchedule); err == nil {
			t.Fatal("unsafe automation input accepted", bad)
		}
	}
	for _, bad := range []BackupSchedule{{Time: "24:00"}, {Time: "1:00"}, {Time: "01:00:00"}, {Time: "01:00", JitterMinutes: -1}, {Time: "01:00", JitterMinutes: 61}} {
		if _, err := RenderAutomation("/opt/ctrldb-example", "/srv/example-data", strings.Repeat("b", 64), strings.Repeat("c", 64), bad); err == nil {
			t.Fatal("invalid backup schedule accepted", bad)
		}
	}
	units, err = RenderAutomation("/opt/ctrldb-example", "/srv/example-data", strings.Repeat("b", 64), strings.Repeat("c", 64), BackupSchedule{Time: "23:59"})
	if err != nil || !strings.Contains(string(units.files[4].data), "OnCalendar=*-*-* 23:59:00 UTC\nRandomizedDelaySec=0\n") {
		t.Fatal("manifest schedule not rendered", err)
	}
}

var testBackupSchedule = BackupSchedule{Time: "01:00", JitterMinutes: 10}

func TestInstallAutomationCreatesEnablesAndStartsTimersOnce(t *testing.T) {
	enabled, b, units := automationFixture(t)
	j := &automationJournal{}
	receipt, err := enabled.InstallAutomation(context.Background(), units, j)
	if err != nil || !receipt.Verified || !receipt.ReplyAccepted || len(receipt.Written) != 7 || !slices.Equal(receipt.Started, units.Timers()) || len(j.intents) != 1 || len(j.records) == 0 || !j.records[len(j.records)-1].Verified {
		t.Fatal("automation install", err, receipt)
	}
	for _, f := range units.files {
		root, _ := os.OpenRoot(b.definitions.directory)
		if verifyUnitBytes(root, f.name, f.data) != nil {
			t.Fatal("unit bytes", f.name)
		}
		_ = root.Close()
	}
	if enabled.Revalidate(context.Background()) != nil {
		t.Fatal("automation enabled or disturbed the original engine")
	}
	if _, err := enabled.InstallAutomation(context.Background(), units, &automationJournal{}); err == nil {
		t.Fatal("automation reinstalled")
	}
	if _, _, err := enabled.EnableAtBoot(context.Background(), &enableJournal{bus: b}); err == nil {
		t.Fatal("engine enabled after the boot guard was installed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.automation.enableCalls != 1 || !slices.Equal(b.automation.started, units.Timers()) {
		t.Fatal("repeated mutation")
	}
	for _, method := range b.calls {
		if slices.Contains([]string{"DisableUnitFiles", "StopUnit", "RestartUnit", "Reload", "ReenableUnitFiles", "LinkUnitFiles"}, method) {
			t.Fatal("unsafe method", method)
		}
	}
}

func TestInstallAutomationRefusesExistingUnitsBeforeWriting(t *testing.T) {
	for _, fault := range []string{"existing file", "existing drop-in", "existing link", "loaded elsewhere", "intent", "canceled", "other stack"} {
		t.Run(fault, func(t *testing.T) {
			enabled, b, units := automationFixture(t)
			dir := b.definitions.directory
			var err error
			switch fault {
			case "existing file":
				err = os.WriteFile(filepath.Join(b.paths[1], units.Names()[0]), []byte("x"), 0400)
			case "existing drop-in":
				err = os.Mkdir(filepath.Join(b.paths[2], units.Names()[2]+".d"), 0755)
			case "existing link":
				if err = os.MkdirAll(filepath.Join(dir, "multi-user.target.wants"), 0755); err == nil {
					err = os.Symlink("/elsewhere", filepath.Join(dir, "multi-user.target.wants", units.Enabled()[0]))
				}
			case "loaded elsewhere":
				b.mu.Lock()
				b.automation.fault = fault
				b.mu.Unlock()
			case "other stack":
				units, err = RenderAutomation("/opt/ctrldb-other", "/srv/example-data", strings.Repeat("b", 64), strings.Repeat("c", 64), testBackupSchedule)
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			j := &automationJournal{fault: fault}
			if _, err := enabled.InstallAutomation(ctx, units, j); err == nil {
				t.Fatal("conflicting automation installed")
			}
			for _, name := range units.Names() {
				if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refusal wrote a unit", name)
				}
			}
		})
	}
}

func TestInstallAutomationPreservesPartialEffectsWithoutRetry(t *testing.T) {
	for _, fault := range []string{"foreign fragment", "drop-in", "wrong link", "extra change", "lost reply", "timer inactive", "authority", "canceled after enable"} {
		t.Run(fault, func(t *testing.T) {
			enabled, b, units := automationFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b.mu.Lock()
			b.automation.fault = fault
			if fault == "canceled after enable" {
				b.automation.cancel = cancel
			}
			b.mu.Unlock()
			j := &automationJournal{fault: fault}
			receipt, err := enabled.InstallAutomation(ctx, units, j)
			if err == nil || receipt.Verified || len(j.records) == 0 || len(j.records[0].Written) != 7 {
				t.Fatal("partial automation accepted or unrecorded", err, receipt)
			}
			if _, err := enabled.InstallAutomation(context.Background(), units, &automationJournal{}); err == nil {
				t.Fatal("failed automation retried")
			}
			for _, name := range units.Names() {
				if _, err := os.Lstat(filepath.Join(b.definitions.directory, name)); err != nil {
					t.Fatal("written unit removed", name)
				}
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.automation.enableCalls > 1 {
				t.Fatal("enable repeated")
			}
		})
	}
}
