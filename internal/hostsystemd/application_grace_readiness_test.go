// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestApplicationGraceReadinessObservesWithoutManagerEffects(t *testing.T) {
	running, b, units := automationFixture(t)
	if _, err := running.InstallAutomation(context.Background(), units, &automationJournal{}); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	count := len(b.calls)
	b.mu.Unlock()
	ready, err := running.loaded.namespace.client.inspectApplicationGrace(context.Background(), units, b.definitions.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	if ready.Revalidate(context.Background()) != nil {
		t.Fatal("fresh readiness refused")
	}
	b.mu.Lock()
	calls := slices.Clone(b.calls[count:])
	b.mu.Unlock()
	for _, call := range calls {
		if !slices.Contains([]string{"GetNameOwner", "GetConnectionUnixUser", "GetConnectionUnixProcessID", "Get", "GetUnit"}, call) {
			t.Fatal("readiness caused manager effect", call)
		}
	}
	ready.Close()
	if ready.Revalidate(context.Background()) == nil {
		t.Fatal("closed readiness revived")
	}
}

func TestApplicationGraceReadinessRefusesDriftAndCannotRevive(t *testing.T) {
	for _, fault := range []string{"missing", "replacement", "content", "mode", "timer inactive", "daemon reload", "drop-in", "foreign fragment", "unloaded", "disabled", "owner", "paths", "timer override", "prefix override", "link", "link replacement", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			running, b, units := automationFixture(t)
			if _, err := running.InstallAutomation(context.Background(), units, &automationJournal{}); err != nil {
				t.Fatal(err)
			}
			ready, err := running.loaded.namespace.client.inspectApplicationGrace(context.Background(), units, b.definitions.directory)
			if err != nil {
				t.Fatal(err)
			}
			defer ready.Close()
			name := units.files[5].name
			path := filepath.Join(b.definitions.directory, name)
			link := timerLink(b.definitions.directory, units.files[6].name)
			ctx := context.Background()
			var changeErr error
			switch fault {
			case "missing":
				changeErr = os.Remove(path)
			case "replacement":
				changeErr = os.Rename(path, path+".saved")
				if changeErr == nil {
					changeErr = os.WriteFile(path, units.files[5].data, 0400)
				}
			case "content":
				changeErr = os.Chmod(path, 0600)
				if changeErr == nil {
					changeErr = os.WriteFile(path, []byte("changed"), 0400)
				}
			case "mode":
				changeErr = os.Chmod(path, 0600)
			case "timer inactive", "daemon reload", "drop-in", "foreign fragment":
				b.mu.Lock()
				b.automation.fault = fault
				b.mu.Unlock()
			case "unloaded":
				b.mu.Lock()
				delete(b.automation.loaded, name)
				b.mu.Unlock()
			case "disabled":
				b.mu.Lock()
				delete(b.automation.enabled, units.files[6].name)
				b.mu.Unlock()
			case "owner":
				b.mu.Lock()
				b.owner = ":1.99"
				b.mu.Unlock()
			case "paths":
				b.mu.Lock()
				b.paths = append(b.paths, t.TempDir())
				b.mu.Unlock()
			case "timer override":
				changeErr = os.Mkdir(filepath.Join(b.definitions.directory, "timer.d"), 0700)
			case "prefix override":
				changeErr = os.Mkdir(filepath.Join(b.definitions.directory, "ctrldb-.timer.d"), 0700)
			case "link":
				changeErr = os.Remove(link.Path)
			case "link replacement":
				changeErr = os.Rename(link.Path, link.Path+".saved")
				if changeErr == nil {
					changeErr = os.Symlink(link.Source, link.Path)
				}
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if changeErr != nil {
				t.Fatal(changeErr)
			}
			if ready.Revalidate(ctx) == nil {
				t.Fatal("drift accepted")
			}
			b.mu.Lock()
			b.automation.fault = ""
			b.mu.Unlock()
			if ready.Revalidate(context.Background()) == nil {
				t.Fatal("failed readiness revived")
			}
		})
	}
}
func TestApplicationGraceReadinessRefusesMissingInputs(t *testing.T) {
	var client *Client
	if _, err := client.InspectApplicationGrace(context.Background(), AutomationUnits{}); err == nil {
		t.Fatal("missing client accepted")
	}
	var ready *ApplicationGraceReadiness
	if ready.Revalidate(context.Background()) == nil {
		t.Fatal("missing readiness accepted")
	}
	ready.Close()
}

func TestApplicationGraceReadinessAllowsPreviousRefusalButRequiresWaitingTimer(t *testing.T) {
	running, b, units := automationFixture(t)
	if _, err := running.InstallAutomation(context.Background(), units, &automationJournal{}); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.automation.fault = "service failed"
	b.mu.Unlock()
	ready, err := running.loaded.namespace.client.inspectApplicationGrace(context.Background(), units, b.definitions.directory)
	if err != nil {
		t.Fatal("previous ownership refusal prevents scheduling", err)
	}
	defer ready.Close()
	b.mu.Lock()
	b.automation.fault = "timer inactive"
	b.mu.Unlock()
	if ready.Revalidate(context.Background()) == nil {
		t.Fatal("inactive timer admitted")
	}
}
