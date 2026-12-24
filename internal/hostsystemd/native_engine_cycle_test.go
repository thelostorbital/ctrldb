// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// nativeCycleAuthority admits every step. The rehearsal checks real systemd,
// containerd and dockerd behaviour, not authorization.
type nativeCycleAuthority struct{ t *testing.T }

func (nativeCycleAuthority) BeforeLoad(context.Context, string, string) error            { return nil }
func (nativeCycleAuthority) Revalidate(ctx context.Context) error                        { return ctx.Err() }
func (nativeCycleAuthority) BeforeStart(context.Context, string, string, []string) error { return nil }
func (nativeCycleAuthority) BeforeUnit(context.Context, string) error                    { return nil }
func (nativeCycleAuthority) BeforeStop(context.Context, string, string, []string) error  { return nil }
func (nativeCycleAuthority) BeforeStopUnit(context.Context, string, uint32, string) error {
	return nil
}
func (nativeCycleAuthority) RevalidateStop(ctx context.Context) error { return ctx.Err() }
func (a nativeCycleAuthority) RecordLoaded(_ context.Context, r LoadReceipt) error {
	a.t.Log("loaded", r.Unit, "referenced", r.Referenced, "verified", r.SettingsVerified)
	return nil
}
func (a nativeCycleAuthority) RecordQueued(_ context.Context, r StartReceipt) error {
	a.t.Log("start queued", r.Unit)
	return nil
}
func (a nativeCycleAuthority) RecordCompleted(_ context.Context, r StartReceipt) error {
	a.t.Log("start completed", r.Unit, r.Result, "running verified", r.RunningVerified)
	return nil
}
func (a nativeCycleAuthority) RecordStopQueued(_ context.Context, r StopReceipt) error {
	a.t.Log("stop queued", r.Unit)
	return nil
}
func (a nativeCycleAuthority) RecordStopCompleted(_ context.Context, r StopReceipt) error {
	a.t.Log("stop completed", r.Unit, r.Result, "stopped verified", r.StoppedVerified)
	return nil
}

// This opt-in rehearsal starts and stops the rendered engine units on a
// separately owned disposable Ubuntu 22.04 host with the pinned runtime files.
// The outer script installs the units, runs the services and reboots between
// phases. Each phase uses the manager connection after the command that opened
// it has ended, as a maintenance session does (live attempt 180).
func TestNativeEngineStopAndStartCycle(t *testing.T) {
	phase := os.Getenv("CTRLDB_NATIVE_ENGINE_CYCLE")
	if phase == "" {
		t.Skip("requires explicitly owned disposable native host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		t.Fatal("requires root Linux amd64")
	}
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	if phase == "render" {
		for path, data := range map[string][]byte{
			"/etc/systemd/system/" + files.UnitName():           files.ServiceUnit(),
			"/etc/systemd/system/" + files.ContainerdUnitName(): files.ContainerdUnit(),
			files.StackDirectory() + "/engine/daemon.json":      files.DaemonJSON(),
			files.StackDirectory() + "/engine/containerd.toml":  files.ContainerdTOML(),
		} {
			if err := os.WriteFile(path, data, 0400); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	if phase == "automation" {
		// The product's own boot, health, backup and grace units: they are
		// ordered after the engine, which keeps its stopped unit loaded.
		units, err := RenderAutomation(files.StackDirectory(), os.Getenv("CTRLDB_NATIVE_MOUNT"), strings.Repeat("a", 64), strings.Repeat("b", 64), BackupSchedule{Time: "04:00"})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range units.files {
			if err := os.WriteFile("/etc/systemd/system/"+f.name, f.data, 0400); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	installed, err := hostruntime.Inspect(ctx)
	if err != nil {
		t.Fatal("pinned runtime files", err)
	}
	defer installed.Close()
	command, finish := context.WithTimeout(ctx, 2*time.Minute)
	defer finish()
	client, err := OpenRetained(command)
	if err != nil {
		t.Fatal("system manager", err)
	}
	defer client.Close()
	a := nativeCycleAuthority{t}
	switch phase {
	case "start":
		loaded, err := client.ReferenceInstalledEngine(command, files, a)
		if err != nil {
			t.Fatal("reference engine", err)
		}
		running, err := loaded.StartUnits(command, a)
		if err != nil {
			t.Fatal("start engine", err)
		}
		finish()
		if err := running.Revalidate(ctx); err != nil {
			t.Fatal("started engine after its command ended", err)
		}
		engine, err := running.OpenEngine(ctx)
		if err != nil {
			t.Fatal("engine connection", err)
		}
		defer engine.Close()
		if err := engine.VerifyConfiguration(ctx, files); err != nil {
			t.Fatal("engine configuration", err)
		}
		processes, err := running.ObserveProcesses(ctx, installed)
		if err != nil {
			t.Fatal("engine processes", err)
		}
		processes.Close()
	case "stop":
		observed, err := client.InspectRunningEngine(command, files, installed)
		if err != nil {
			t.Fatal("inspect running engine", err)
		}
		defer observed.Close()
		finish()
		if err := observed.Revalidate(ctx); err != nil {
			t.Fatal("observed engine after its command ended", err)
		}
		receipts, err := observed.StopUnits(ctx, a)
		if err != nil || len(receipts) != 2 {
			t.Fatal("stop engine", err, len(receipts))
		}
	default:
		t.Fatal("unknown phase", phase)
	}
}
