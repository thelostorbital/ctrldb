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

func TestReferenceInstalledEngineHandlesOnlyExactIdleDefinitions(t *testing.T) {
	for _, alreadyLoaded := range []int{0, 1, 2} {
		n, b, j := loadFixture(t)
		d := b.definitions
		names := []string{d.files.ContainerdUnitName(), d.files.UnitName()}
		b.mu.Lock()
		for _, name := range names[:alreadyLoaded] {
			d.loaded[name] = true
		}
		b.calls = nil
		b.mu.Unlock()
		loaded, err := n.client.referenceInstalledEngine(context.Background(), d.files, j, d.directory)
		if err != nil || loaded == nil || j.before != 1 || len(j.receipts) != 2 {
			t.Fatal("reference failed", alreadyLoaded, err)
		}
		if loaded.Revalidate(context.Background()) != nil {
			t.Fatal("reference lost")
		}
		b.mu.Lock()
		if len(d.refs) != 2 || d.refs[names[0]] != 1 || d.refs[names[1]] != 1 {
			t.Fatal("missing connection references")
		}
		loads := 0
		for _, method := range b.calls {
			if method == "LoadUnit" {
				loads++
			}
			if slices.Contains([]string{"StartUnit", "EnableUnitFiles", "StopUnit", "Reload", "RestartUnit"}, method) {
				t.Fatal("reference changed lifecycle", method)
			}
		}
		b.mu.Unlock()
		if loads != 2-alreadyLoaded {
			t.Fatal("reloaded an existing definition")
		}
		if retry, err := n.client.referenceInstalledEngine(context.Background(), d.files, j, d.directory); err == nil || retry != nil {
			t.Fatal("reference retried")
		}
		// The returned capability uses the existing independently authorized start.
		b.mu.Lock()
		b.startup = &startBus{running: map[string]uint32{}}
		b.mu.Unlock()
		running, err := loaded.StartUnits(context.Background(), &startJournal{bus: b})
		if err != nil || running == nil {
			t.Fatal("verified reference could not start", err)
		}
		running.Close()
	}
}

func TestReferenceInstalledEngineRejectsUnsafeOrInterruptedAcquisition(t *testing.T) {
	for _, fault := range []string{"intent", "authority", "record", "canceled", "load denied", "ref denied", "wrong path", "active", "job", "foreign exec", "foreign file", "inode at intent", "inode after receipt"} {
		t.Run(fault, func(t *testing.T) {
			n, b, j := loadFixture(t)
			d := b.definitions
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			replace := func() {
				path := filepath.Join(d.directory, d.files.UnitName())
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, d.files.ServiceUnit(), 0400); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "intent":
				j.refuse = true
			case "authority":
				j.refuseAt = 1
			case "record":
				j.failRecord = true
			case "canceled":
				cancel()
			case "load denied":
				d.failLoad = d.files.ContainerdUnitName()
			case "ref denied":
				d.failRef = d.files.ContainerdUnitName()
			case "wrong path":
				d.badPath = true
			case "active":
				d.loaded[d.files.ContainerdUnitName()] = true
				d.badProperty = "ActiveState"
			case "job":
				d.loaded[d.files.ContainerdUnitName()] = true
				d.badProperty = "Job"
			case "foreign exec":
				d.loaded[d.files.ContainerdUnitName()] = true
				d.badProperty = "ExecStartEx"
			case "foreign file":
				if err := os.Chmod(filepath.Join(d.directory, d.files.UnitName()), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d.directory, d.files.UnitName()), []byte("foreign"), 0400); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(d.directory, d.files.UnitName()), 0400); err != nil {
					t.Fatal(err)
				}
			case "inode at intent":
				j.hook = replace
			case "inode after receipt":
				j.recordHook = replace
			}
			got, err := n.client.referenceInstalledEngine(ctx, d.files, j, d.directory)
			if err == nil || got != nil {
				t.Fatal("unsafe reference accepted")
			}
			if fault != "canceled" {
				before := j.before
				if retry, err := n.client.referenceInstalledEngine(context.Background(), d.files, j, d.directory); err == nil || retry != nil || j.before != before {
					t.Fatal("failed reference retried")
				}
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, method := range b.calls {
				if slices.Contains([]string{"StartUnit", "EnableUnitFiles", "StopUnit", "Reload", "RestartUnit"}, method) {
					t.Fatal("reference mutated lifecycle")
				}
			}
			if slices.Contains([]string{"intent", "authority", "canceled", "active", "job", "foreign exec", "foreign file", "inode at intent"}, fault) {
				for _, method := range b.calls {
					if method == "LoadUnit" || method == "RefUnit" {
						t.Fatal("mutation after preflight refusal", method)
					}
				}
			}
		})
	}
}

func TestReferencedEngineDetectsReplacementBeforeStart(t *testing.T) {
	n, b, j := loadFixture(t)
	d := b.definitions
	loaded, err := n.client.referenceInstalledEngine(context.Background(), d.files, j, d.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	path := filepath.Join(d.directory, d.files.UnitName())
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, d.files.ServiceUnit(), 0400); err != nil {
		t.Fatal(err)
	}
	if loaded.Revalidate(context.Background()) == nil {
		t.Fatal("same-byte inode substitution accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if loaded.Revalidate(context.Background()) == nil {
		t.Fatal("failed observation revived after restoration")
	}
	authority := &startJournal{bus: b}
	if running, err := loaded.StartUnits(context.Background(), authority); err == nil || running != nil || authority.before != 0 {
		t.Fatal("replacement reached start authority")
	}
}

func TestReferenceInstalledEngineRevalidatesEveryManagerEffect(t *testing.T) {
	for _, refuseAt := range []int{1, 2, 3, 4, 5} {
		n, b, j := loadFixture(t)
		d := b.definitions
		j.refuseAt = refuseAt
		if got, err := n.client.referenceInstalledEngine(context.Background(), d.files, j, d.directory); err == nil || got != nil {
			t.Fatal("expired authority accepted", refuseAt)
		}
		b.mu.Lock()
		effects := 0
		for _, method := range b.calls {
			if method == "LoadUnit" || method == "RefUnit" {
				effects++
			}
		}
		b.mu.Unlock()
		if effects != refuseAt-1 {
			t.Fatal("manager effect after authority refusal", refuseAt, effects)
		}
	}
}
