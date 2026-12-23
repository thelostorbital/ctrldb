// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// AutomationUnits are the fixed boot guard and the health, backup and application grace timer
// units of one stack. Each service runs only fixed agent commands of the
// installed release; there is no executable, argument or schedule override.
type AutomationUnits struct {
	stack  string
	files  []automationFile
	digest string
}
type automationFile struct {
	name string
	data []byte
}

func (a AutomationUnits) SHA256() string { return a.digest }
func (a AutomationUnits) Names() []string {
	names := []string{}
	for _, f := range a.files {
		names = append(names, f.name)
	}
	return names
}

// Timers are started now; the services run only when their timers fire.
func (a AutomationUnits) Timers() []string {
	stem := filepath.Base(a.stack)
	return []string{stem + "-health.timer", stem + "-backup.timer", stem + "-application-grace.timer"}
}

// Enabled lists the units linked for later boots: the boot guard and timers.
func (a AutomationUnits) Enabled() []string {
	return append([]string{filepath.Base(a.stack) + "-boot.service"}, a.Timers()...)
}

func (a AutomationUnits) links(directory string) []UnitFileChange {
	enabled := a.Enabled()
	return []UnitFileChange{
		{"symlink", filepath.Join(directory, "multi-user.target.wants", enabled[0]), filepath.Join(directory, enabled[0])},
		timerLink(directory, enabled[1]), timerLink(directory, enabled[2]), timerLink(directory, enabled[3]),
	}
}

// BackupSchedule is the signed daily base backup time in UTC and its
// randomized delay, from the manifest's spec.pbm.backup.schedule.
type BackupSchedule struct {
	Time          string `json:"time"`
	JitterMinutes int    `json:"jitterMinutes"`
}

var backupClock = regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):[0-5][0-9]$`)

// Valid accepts an HH:MM UTC time and at most one hour of delay.
func (b BackupSchedule) Valid() bool {
	return backupClock.MatchString(b.Time) && b.JitterMinutes >= 0 && b.JitterMinutes <= 60
}

// RenderAutomation binds the services to the exact installed release, data
// mount and enrolled controller key pin. The engine itself is never enabled:
// at boot the guard runs the full signed-configuration, disk, release,
// identity, released ownership and TLS inspection, retaining the automation
// gate and local custody through native D-Bus engine startup. The
// backup runs daily at the signed schedule; Persistent catches up a run
// missed while the VM was off.
//
// ProtectSystem=strict mounts every path read-only inside each unit unless it
// is listed in ReadWritePaths. Every unit inspects the data volume, which
// requires a writable mount; the data mount is therefore listed, so the
// sandboxed view keeps the real mount's state. Live attempt 137 (12 Dec 2026)
// showed health publication and grace retirement refusing on every run because
// the data mount appeared read-only to them.

func RenderAutomation(stack, dataMount, bundle, pin string, backup BackupSchedule) (AutomationUnits, error) {
	layout, err := hostlayout.New(stack, dataMount)
	if err != nil || !backup.Valid() || filepath.Dir(stack) != "/opt" || filepath.Clean(stack) != stack || !hostlayout.ValidStackName(filepath.Base(stack)) || !runnerHash.MatchString(bundle) || !runnerHash.MatchString(pin) || layout.DataMount() != dataMount {
		return AutomationUnits{}, errManager
	}
	stem := filepath.Base(stack)
	agent := filepath.Join(stack, ".release-"+bundle, "ctrldb-agent")
	service := func(description, command, limit, writable string) []byte {
		return fmt.Appendf(nil, `[Unit]
Description=%s for %s
After=%s-engine.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=%s %s --stack %s --session-key-sha256 %s
TimeoutStartSec=%s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=%s/%s %s
`, description, stem, stem, agent, command, stack, pin, limit, stack, writable, dataMount)
	}
	timer := func(description, schedule string) []byte {
		return fmt.Appendf(nil, `[Unit]
Description=%s for %s

[Timer]
%s

[Install]
WantedBy=timers.target
`, description, stem, schedule)
	}
	guard := fmt.Appendf(nil, `[Unit]
Description=CtrlDB verified boot for %s
After=network-online.target local-fs.target
Wants=network-online.target
RequiresMountsFor=%s %s

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=%s boot-start --stack %s --session-key-sha256 %s
TimeoutStartSec=600
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=%s %s

[Install]
WantedBy=multi-user.target
`, stem, stack, dataMount, agent, stack, pin, stack, dataMount)
	files := []automationFile{
		{stem + "-boot.service", guard},
		{stem + "-health.service", service("CtrlDB health publication", "publish-health", "120", "automation")},
		{stem + "-health.timer", timer("CtrlDB health publication schedule", "OnBootSec=2min\nOnCalendar=*:0/5\nRandomizedDelaySec=30\nAccuracySec=15s\nPersistent=false")},
		{stem + "-backup.service", service("CtrlDB scheduled base backup", "scheduled-backup", "4h15min", "automation")},
		{stem + "-backup.timer", timer("CtrlDB scheduled base backup schedule", fmt.Sprintf("OnCalendar=*-*-* %s:00 UTC\nRandomizedDelaySec=%d\nPersistent=true", backup.Time, backup.JitterMinutes*60))},
		{stem + "-application-grace.service", service("CtrlDB application grace retirement", "application-grace", "120", "application-grace-work")},
		{stem + "-application-grace.timer", timer("CtrlDB application grace observation schedule", "OnBootSec=3min\nOnUnitInactiveSec=1min\nAccuracySec=5s\nPersistent=false")},
	}
	pairs := [][2]string{}
	for _, f := range files {
		pairs = append(pairs, [2]string{f.name, string(f.data)})
	}
	raw, _ := json.Marshal(struct {
		Stack, DataMount string
		Files            [][2]string
	}{stack, dataMount, pairs})
	sum := sha256.Sum256(raw)
	return AutomationUnits{stack, files, hex.EncodeToString(sum[:])}, nil
}

// AutomationReceipt preserves every observed effect of the single attempt.
type AutomationReceipt struct {
	Schema        string           `json:"schema"`
	UnitsSHA256   string           `json:"unitsSHA256"`
	Manager       string           `json:"manager"`
	Written       []string         `json:"written"`
	Changes       []UnitFileChange `json:"changes"`
	ReplyAccepted bool             `json:"replyAccepted"`
	Started       []string         `json:"started"`
	Verified      bool             `json:"verified"`
	ObservedAt    time.Time        `json:"observedAt"`
}

// AutomationAuthority must bind the installation to the activated grant and
// current claim. BeforeAutomation persists intent; RecordAutomation preserves
// partial effects even after cancellation. Nothing here authorizes a retry.
type AutomationAuthority interface {
	BeforeAutomation(context.Context, AutomationReceipt) error
	Revalidate(context.Context) error
	RecordAutomation(context.Context, AutomationReceipt) error
}

func timerLink(directory, timer string) UnitFileChange {
	return UnitFileChange{"symlink", filepath.Join(directory, "timers.target.wants", timer), filepath.Join(directory, timer)}
}

// InstallAutomation creates the seven unit files, loads them, enables the boot
// guard and three timers once with runtime=false and force=false, starts the
// timers and verifies their state, while the original engine keeps running
// and stays disabled. It shares the single boot-transition attempt with
// EnableAtBoot. It never stops, disables, reloads or replaces a unit; any
// failure closes the connection and preserves effects for investigation.
func (r *RunningUnits) InstallAutomation(ctx context.Context, units AutomationUnits, a AutomationAuthority) (AutomationReceipt, error) {
	var receipt AutomationReceipt
	if ctx == nil || ctx.Err() != nil || a == nil || r == nil || r.loaded == nil || units.digest == "" || units.stack != r.loaded.files.StackDirectory() || r.loaded.bootAttempted == nil || !r.loaded.bootAttempted.CompareAndSwap(false, true) {
		return receipt, errManager
	}
	l := r.loaded
	c := l.namespace.client
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return receipt, errManager
	}
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	names := units.Names()
	if l.checkStartState(ctx, r.receipts) != nil || automationAbsent(ctx, l.namespace.paths, names, units.links(l.directory)) != nil || l.namespace.absentUnits(ctx, names) != nil {
		return receipt, errManager
	}
	owner := c.state.owner.Load().(string)
	receipt = AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.digest, Manager: owner, Written: []string{}, Changes: []UnitFileChange{}, Started: []string{}, ObservedAt: walltime.Now()}
	if a.BeforeAutomation(ctx, receipt) != nil || a.Revalidate(ctx) != nil || ctx.Err() != nil {
		return receipt, errManager
	}
	record := func() error {
		receipt.ObservedAt = walltime.Now()
		recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer stop()
		return a.RecordAutomation(recordCtx, receipt)
	}
	root, err := os.OpenRoot(l.directory)
	if err != nil {
		return receipt, errManager
	}
	defer func() { _ = root.Close() }()
	for _, f := range units.files {
		written := writeUnitFile(root, f.name, f.data)
		if written {
			receipt.Written = append(receipt.Written, f.name)
		}
		if !written || ctx.Err() != nil {
			_ = record()
			return receipt, errManager
		}
	}
	if record() != nil || a.Revalidate(ctx) != nil {
		return receipt, errManager
	}
	obj := c.state.conn.Object(owner, managerPath)
	for _, f := range units.files {
		var object dbus.ObjectPath
		if obj.CallWithContext(ctx, manager+".LoadUnit", dbus.FlagNoAutoStart, f.name).Store(&object) != nil || object != unitPath(f.name) || c.state.untrusted.Load() || checkAutomationUnit(ctx, c, l.directory, f.name, false) != nil {
			_ = record()
			return receipt, errManager
		}
	}
	timers := units.Timers()
	var carriesInstallInfo bool
	var changes []UnitFileChange
	call := obj.CallWithContext(ctx, manager+".EnableUnitFiles", dbus.FlagNoAutoStart, units.Enabled(), false, false)
	expected := units.links(l.directory)
	if call.Store(&carriesInstallInfo, &changes) == nil {
		receipt.Changes = changes
	}
	slices.SortFunc(changes, func(x, y UnitFileChange) int {
		if x.Path < y.Path {
			return -1
		}
		if x.Path > y.Path {
			return 1
		}
		return 0
	})
	slices.SortFunc(expected, func(x, y UnitFileChange) int {
		if x.Path < y.Path {
			return -1
		}
		return 1
	})
	receipt.ReplyAccepted = call.Err == nil && carriesInstallInfo && slices.Equal(changes, expected) && !c.state.untrusted.Load()
	if record() != nil || !receipt.ReplyAccepted || a.Revalidate(ctx) != nil {
		return receipt, errManager
	}
	for _, timer := range timers {
		var job dbus.ObjectPath
		if obj.CallWithContext(ctx, manager+".StartUnit", dbus.FlagNoAutoStart, timer, "fail").Store(&job) != nil || jobID(job) == 0 || c.state.untrusted.Load() {
			_ = record()
			return receipt, errManager
		}
		receipt.Started = append(receipt.Started, timer)
	}
	if record() != nil {
		return receipt, errManager
	}
	// Timer start jobs complete without running their services; poll state.
	for _, f := range units.files {
		if waitAutomationUnit(ctx, c, l.directory, f.name) != nil {
			_ = record()
			return receipt, errManager
		}
	}
	if verifyEnableLinks(units.links(l.directory)) != nil || l.checkStartState(ctx, r.receipts) != nil || a.Revalidate(ctx) != nil || ctx.Err() != nil {
		_ = record()
		return receipt, errManager
	}
	receipt.Verified = true
	if record() != nil {
		return receipt, errManager
	}
	good = true
	return receipt, nil
}

// automationAbsent refuses any pre-existing file, drop-in or enablement link
// for these names in every unit path; nothing is adopted or replaced.
func automationAbsent(ctx context.Context, paths, names []string, links []UnitFileChange) error {
	for _, directory := range paths {
		root, err := os.OpenRoot(directory)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errManager
		}
		info, statErr := root.Stat(".")
		ok := statErr == nil && info.IsDir() && info.Mode().Perm()&0022 == 0 && hostfs.RootOwnedByCurrentUser(root)
		for _, name := range names {
			for _, candidate := range []string{name, name + ".d", name + ".wants", name + ".requires"} {
				if _, err := root.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
					ok = false
				}
			}
		}
		for _, link := range links {
			rel := filepath.Join(filepath.Base(filepath.Dir(link.Path)), filepath.Base(link.Path))
			if _, err := root.Lstat(rel); !errors.Is(err, os.ErrNotExist) {
				ok = false
			}
		}
		_ = root.Close()
		if !ok || ctx.Err() != nil {
			return errManager
		}
	}
	return nil
}

func writeUnitFile(root *os.Root, name string, data []byte) bool {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return false
	}
	n, err := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err != nil || n != len(data) || syncErr != nil || closeErr != nil {
		return false
	}
	dir, err := root.Open(".")
	if err != nil {
		return false
	}
	syncErr = dir.Sync()
	return dir.Close() == nil && syncErr == nil && verifyUnitBytes(root, name, data) == nil
}

func readUnitProperty(ctx context.Context, c *Client, name, iface, property string) (dbus.Variant, error) {
	var value dbus.Variant
	err := c.state.conn.Object(c.state.owner.Load().(string), unitPath(name)).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, iface, property).Store(&value)
	return value, err
}

// checkAutomationUnit verifies systemd parsed exactly the created fragment.
// Timer services are static; the boot guard is enabled but never started
// here; timers are enabled and waiting once started.
func checkAutomationUnit(ctx context.Context, c *Client, directory, name string, started bool) error {
	unit := service + ".Unit"
	state := "static"
	active, sub := "inactive", "dead"
	guard := strings.HasSuffix(name, "-boot.service")
	switch {
	case guard:
		state = "disabled"
		if started {
			state = "enabled"
		}
	case filepath.Ext(name) == ".timer":
		state = "disabled"
		if started {
			state, active, sub = "enabled", "active", "waiting"
		}
	}
	want := []unitProperty{{unit, "Id", name}, {unit, "LoadState", "loaded"}, {unit, "FragmentPath", filepath.Join(directory, name)}, {unit, "DropInPaths", []string{}}, {unit, "Transient", false}, {unit, "UnitFileState", state}}
	if started || filepath.Ext(name) == ".timer" || guard {
		want = append(want, unitProperty{unit, "ActiveState", active}, unitProperty{unit, "SubState", sub})
	}
	for _, p := range want {
		value, err := readUnitProperty(ctx, c, name, p.Interface, p.Name)
		if err != nil || !matchesProperty(value, p.Value) || c.state.untrusted.Load() || ctx.Err() != nil {
			return errManager
		}
	}
	return nil
}

func waitAutomationUnit(ctx context.Context, c *Client, directory, name string) error {
	for {
		if strings.HasSuffix(name, "-boot.service") {
			return checkAutomationUnit(ctx, c, directory, name, true)
		}
		if filepath.Ext(name) != ".timer" {
			// A timer may legitimately fire its service later; only the
			// definition, never a run state, is checked for services.
			value, err := readUnitProperty(ctx, c, name, service+".Unit", "UnitFileState")
			if err != nil || !matchesProperty(value, "static") {
				return errManager
			}
			return nil
		}
		if checkAutomationUnit(ctx, c, directory, name, true) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errManager
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func verifyEnableLinks(links []UnitFileChange) error {
	for _, link := range links {
		info, err := os.Lstat(link.Path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return errManager
		}
		target, err := os.Readlink(link.Path)
		if err != nil || target != link.Source {
			return errManager
		}
	}
	return nil
}
